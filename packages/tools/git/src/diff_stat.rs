use super::*;

const MAX_FILE: usize = 8 << 20;
const MAX_READ_BYTES: usize = 128 << 20;
const MAX_INDEX_ENTRIES: usize = 16_384;
const MAX_STAT_ROWS: usize = 1024;
const MAX_STAT_WIDTH: usize = 256;
const MAX_EDIT_CELLS: usize = 16_000_000;

#[cfg(windows)]
fn append_detail(
    output: &mut Text,
    diff: FileDiff,
    edit_budget: &mut usize,
) -> Result<(), RepositoryError> {
    let remaining = crate::diff::MAX_DIFF_OUTPUT
        .checked_sub(output.len() + 1)
        .ok_or(RepositoryError::FileTooLarge)?;
    let detail = diff
        .unified_bounded(edit_budget, remaining)
        .ok_or(RepositoryError::FileTooLarge)?;
    output
        .try_push_str(&detail)
        .map_err(|_| RepositoryError::FileTooLarge)?;
    output
        .try_push('\n')
        .map_err(|_| RepositoryError::FileTooLarge)?;
    Ok(())
}

fn literal_path(path: &str) -> Result<(), RepositoryError> {
    validate_worktree_path(path)?;
    if !release_porcelain::ordinary(path) {
        return Err(RepositoryError::InvalidWorktreePath);
    }
    #[cfg(windows)]
    if !path.split('/').all(linked_write::ordinary_name) {
        return Err(RepositoryError::InvalidWorktreePath);
    }
    Ok(())
}

fn listing_path(path: &str) -> Result<(), RepositoryError> {
    validate_worktree_path(path)?;
    for component in path.split('/') {
        if component.eq_ignore_ascii_case(".git") {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        #[cfg(windows)]
        {
            let stem = component.split('.').next().unwrap_or("");
            if !linked_write::git_path_component(component)
                || (stem.ends_with(' ') && !linked_write::git_path_component(stem.trim_end_matches(' ')))
            {
                return Err(RepositoryError::InvalidWorktreePath);
            }
        }
    }
    Ok(())
}

fn validate_listing_index(index: &Index) -> Result<(), RepositoryError> {
    let mut previous = None;
    for entry in &index.entries {
        let path = entry.path.as_str();
        listing_path(path)?;
        if previous.is_some_and(|previous: &str| previous >= path)
            || entry.stage != 0
            || !matches!(entry.mode, 0o100644 | 0o100755)
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        previous = Some(path);
    }
    Ok(())
}

fn append_listed_path(
    output: &mut Text,
    path: &str,
    nul: bool,
    quote_high: bool,
) -> Result<(), RepositoryError> {
    append_bounded_path_field(
        output, path, Some(if nul { '\0' } else { '\n' }), quote_high, crate::diff::MAX_DIFF_OUTPUT,
    )
}

fn append_path_field(
    output: &mut Text,
    path: &str,
    delimiter: char,
    quote_high: bool,
) -> Result<(), RepositoryError> {
    append_bounded_path_field(output, path, Some(delimiter), quote_high, crate::diff::MAX_DIFF_OUTPUT)
}

fn append_bounded_path_field(
    output: &mut Text,
    path: &str,
    delimiter: Option<char>,
    quote_high: bool,
    limit: usize,
) -> Result<(), RepositoryError> {
    let escape_len = |c: char| match c {
        '"' | '\\' => 2,
        _ if quote_high && !c.is_ascii() => 4 * c.len_utf8(),
        _ => c.len_utf8(),
    };
    let length = if delimiter == Some('\0') { path.len() } else { path.chars().map(escape_len).sum() };
    let quoted = length != path.len();
    let record_length = length + (if quoted { 2 } else { 0 }) + usize::from(delimiter.is_some());
    if record_length > limit.saturating_sub(output.len()) {
        return Err(RepositoryError::FileTooLarge);
    }
    if quoted {
        output.try_push('"').map_err(|_| RepositoryError::FileTooLarge)?;
        for c in path.chars() {
            match c {
                '"' | '\\' => output.try_push('\\').map_err(|_| RepositoryError::FileTooLarge)?,
                _ if quote_high && !c.is_ascii() => {
                    let mut encoded = [0; 4];
                    for byte in c.encode_utf8(&mut encoded).bytes() {
                        for part in [b'\\', b'0' + (byte >> 6), b'0' + ((byte >> 3) & 7), b'0' + (byte & 7)] {
                            output.try_push(char::from(part)).map_err(|_| RepositoryError::FileTooLarge)?;
                        }
                    }
                    continue;
                }
                _ => {}
            }
            output.try_push(c).map_err(|_| RepositoryError::FileTooLarge)?;
        }
        output.try_push('"').map_err(|_| RepositoryError::FileTooLarge)?;
    } else {
        output.try_push_str(path).map_err(|_| RepositoryError::FileTooLarge)?;
    }
    if let Some(delimiter) = delimiter {
        output.try_push(delimiter).map_err(patch_too_large)?;
    }
    Ok(())
}

fn stat_display_path(path: &str, quote_high: bool) -> Result<Text, RepositoryError> {
    if path.is_ascii() && !path.contains('"') {
        literal_path(path)?;
        return Ok(Text::from(path));
    }
    listing_path(path)?;
    if path.bytes().any(|byte| {
        byte.is_ascii() && !byte.is_ascii_alphanumeric() && !b" ._-/\"".contains(&byte)
    }) {
        return Err(RepositoryError::InvalidWorktreePath);
    }
    // Escaping leaves only ASCII columns. Unquoted UTF-8 requires a
    // display-width policy that this bounded renderer does not have.
    if !quote_high && !path.is_ascii() {
        return Err(RepositoryError::UnsupportedLayout);
    }
    let mut display = Text::new();
    // A complete escaped label can never fit beyond the maximum stat width.
    append_bounded_path_field(&mut display, path, None, quote_high, MAX_STAT_WIDTH)?;
    Ok(display)
}

fn diff_quote_high(value: &str) -> Result<bool, RepositoryError> {
    let value = value.split(['#', ';']).next().unwrap_or("").trim();
    let value = if let Some(quoted) = value.strip_prefix('"') {
        quoted.strip_suffix('"').ok_or(RepositoryError::UnsupportedLayout)?
    } else {
        value
    };
    if ["true", "yes", "on", "1"].iter().any(|word| value.eq_ignore_ascii_case(word)) {
        return Ok(true);
    }
    if ["false", "no", "off", "0", ""].iter().any(|word| value.eq_ignore_ascii_case(word)) {
        return Ok(false);
    }
    Err(RepositoryError::UnsupportedLayout)
}

struct ListingSelection<'a> {
    prefix: &'a str,
    selectors: &'a [(&'a str, bool)],
}

const MAX_LISTING_SELECTORS: usize = 64;
pub(super) const MAX_LISTING_SELECTOR_BYTES: usize = 4096;

fn listing_selectors(paths: &[Text]) -> Result<Vector<(&str, bool)>, RepositoryError> {
    if paths.len() > MAX_LISTING_SELECTORS || paths.iter().any(|path| path.len() > MAX_LISTING_SELECTOR_BYTES) {
        return Err(RepositoryError::FileTooLarge);
    }
    let mut selectors =
        Vector::with_capacity(paths.len()).map_err(|_| RepositoryError::FileTooLarge)?;
    for path in paths {
        let name = path.strip_suffix('/').unwrap_or(path);
        if name != "." {
            listing_path(name)?;
            if name.contains(['*', '?', '[', ':']) {
                return Err(RepositoryError::InvalidWorktreePath);
            }
        }
        selectors.push((name, path.ends_with('/')));
    }
    Ok(selectors)
}

fn below<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    path.strip_prefix(directory)?.strip_prefix('/')
}

impl ListingSelection<'_> {
    fn relative<'a>(&self, path: &'a str) -> Option<&'a str> {
        if self.prefix.is_empty() { Some(path) } else { below(path, self.prefix) }
    }

    fn matches(relative: &str, (name, directory_only): (&str, bool)) -> bool {
        name == "." || (!directory_only && relative == name) || below(relative, name).is_some()
    }

    fn selects(&self, relative: &str) -> bool {
        self.selectors.is_empty()
            || self.selectors.iter().any(|&spec| Self::matches(relative, spec))
    }
}

enum CommitFileListing<'a> {
    Names,
    ExactRenameStatus,
    FirstParent { name_status: bool },
    Compare { from: &'a str, name_status: bool, path: Option<&'a Text> },
}

type ComparedEntries<'a> = (Option<&'a IndexEntry>, Option<&'a IndexEntry>);

fn ordered_entry_pairs<'a>(
    old: &'a [IndexEntry], new: &'a [IndexEntry],
) -> impl Iterator<Item = ComparedEntries<'a>> {
    let mut before = old.iter().peekable();
    let mut after = new.iter().peekable();
    core::iter::from_fn(move || {
        use core::cmp::Ordering;
        Some(match (before.peek(), after.peek()) {
            (Some(old), Some(new)) => match old.path.as_bytes().cmp(new.path.as_bytes()) {
                Ordering::Less => (before.next(), None),
                Ordering::Greater => (None, after.next()),
                Ordering::Equal => (before.next(), after.next()),
            },
            (Some(_), None) => (before.next(), None),
            (None, Some(_)) => (None, after.next()),
            (None, None) => return None,
        })
    })
}

pub(super) fn pair_exact_renames(changes: &mut [ComparedEntries<'_>]) -> Result<(), RepositoryError> {
    const MAX_CANDIDATES: usize = 128;
    let mut deletes = Vector::new();
    let mut adds = Vector::new();
    for (at, &(old, new)) in changes.iter().enumerate() {
        let slots = match (old, new) {
            (Some(_), None) => &mut deletes,
            (None, Some(_)) => &mut adds,
            _ => continue,
        };
        if slots.len() == MAX_CANDIDATES {
            return Err(RepositoryError::FileTooLarge);
        }
        slots.push(at);
    }

    fn basename(entry: &IndexEntry) -> &str {
        entry.path.rsplit('/').next().unwrap_or(&entry.path)
    }
    for (position, &at) in adds.iter().enumerate() {
        let dest = changes[at].1.ok_or(RepositoryError::UnsupportedLayout)?;
        let mut sources = deletes.iter().copied().filter_map(|source_at| {
            let source = changes[source_at].0?;
            (source.id == dest.id).then_some((source_at, source))
        });
        let Some(first) = sources.next() else { continue };
        let mut preferred = None;
        let mut multiple_sources = false;
        let mut different_mode = false;
        for candidate in core::iter::once(first).chain(sources) {
            multiple_sources |= candidate.0 != first.0;
            different_mode |= candidate.1.mode != dest.mode;
            if basename(candidate.1) == basename(dest) && preferred.replace(candidate).is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        // Same-basename preference is qualified. Do not resolve other ties
        // by relying on Git's incidental iteration order.
        let competing_dest = adds[position + 1..].iter().any(|&other| {
            changes[other].1.is_some_and(|entry| entry.id == dest.id
                && (preferred.is_none() || basename(entry) == basename(dest)))
        });
        if competing_dest || (multiple_sources && (preferred.is_none() || different_mode)) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let (source_at, source) = preferred.unwrap_or(first);
        changes[source_at] = (None, None);
        changes[at].0 = Some(source);
    }
    Ok(())
}

fn staged_rename_display(old: &str, new: &str, quote_high: bool) -> Result<Text, RepositoryError> {
    if old.len() + new.len() + 7 > MAX_STAT_WIDTH {
        return Err(RepositoryError::FileTooLarge);
    }
    let old_display = stat_display_path(old, quote_high)?;
    let new_display = stat_display_path(new, quote_high)?;
    let display = if old_display.starts_with('"') || new_display.starts_with('"') {
        // Git displays complete, individually escaped paths when either
        // side needs quoting, even if they share directory components.
        mrml_runtime::mrml_format!("{old_display} => {new_display}")
    } else {
        staged_unquoted_rename_display(old, new)
    };
    if display.len() > MAX_STAT_WIDTH {
        return Err(RepositoryError::FileTooLarge);
    }
    Ok(display)
}

fn staged_unquoted_rename_display(old: &str, new: &str) -> Text {
    // Prefixes and suffixes meet only at path-component boundaries. Match
    // the suffix after excluding the shared leading directories.
    let mut prefix = 0;
    for (left, right) in old.split('/').zip(new.split('/')) {
        if left != right || prefix + left.len() >= old.len() || prefix + right.len() >= new.len() {
            break;
        }
        prefix += left.len() + 1;
    }
    let head = &old[..prefix];
    let old = &old[prefix..];
    let new = &new[prefix..];
    let mut suffix = 0;
    for (left, right) in old.rsplit('/').zip(new.rsplit('/')) {
        if left != right {
            break;
        }
        suffix += left.len() + usize::from(suffix != 0);
    }
    if suffix != 0 {
        let tail = &old[old.len() - suffix..];
        let from = old[..old.len() - suffix].trim_end_matches('/');
        let to = new[..new.len() - suffix].trim_end_matches('/');
        mrml_runtime::mrml_format!("{head}{{{from} => {to}}}/{tail}")
    } else if prefix != 0 {
        mrml_runtime::mrml_format!("{head}{{{old} => {new}}}")
    } else {
        mrml_runtime::mrml_format!("{old} => {new}")
    }
}
fn append_staged_rename_summary(
    output: &mut Text, display: &str, old: u32, new: u32,
) -> Result<(), RepositoryError> {
    let rename = mrml_runtime::mrml_format!(" rename {display} (100%)\n");
    let mode = if old != new {
        mrml_runtime::mrml_format!(" mode change {old:06o} => {new:06o}\n")
    } else {
        Text::new()
    };
    if rename.len() + mode.len() > crate::diff::MAX_DIFF_OUTPUT.saturating_sub(output.len()) {
        return Err(RepositoryError::FileTooLarge);
    }
    output.try_push_str(&rename).map_err(patch_too_large)?;
    output.try_push_str(&mode).map_err(patch_too_large)
}

fn append_staged_summary_row(
    output: &mut Text, path: &str, old: Option<u32>, new: Option<u32>, quote_high: bool,
) -> Result<(), RepositoryError> {
    let prefix = match (old, new) {
        (None, Some(new)) => mrml_runtime::mrml_format!(" create mode {new:06o} "),
        (Some(old), None) => mrml_runtime::mrml_format!(" delete mode {old:06o} "),
        (Some(old), Some(new)) if old != new => {
            mrml_runtime::mrml_format!(" mode change {old:06o} => {new:06o} ")
        }
        _ => return Ok(()),
    };
    output.try_push_str(&prefix).map_err(patch_too_large)?;
    append_listed_path(output, path, false, quote_high)
}

fn append_staged_raw_row(
    output: &mut Text,
    path: &str,
    (old, new): ComparedEntries<'_>,
    format: ObjectFormat,
    nul: bool,
    quote_high: bool,
) -> Result<(), RepositoryError> {
    let status = match (old, new) {
        (None, Some(_)) => "A",
        (Some(_), None) => "D",
        (Some(old), Some(new)) if old.path != new.path => "R100",
        (Some(_), Some(_)) => "M",
        (None, None) => return Err(RepositoryError::UnsupportedLayout),
    };
    let zero = &ZERO_OBJECT_ID[..2 * format.hash_len()];
    let old_id = old.map(|entry| entry.id.to_hex());
    let new_id = new.map(|entry| entry.id.to_hex());
    let old_mode = old.map_or(0, |entry| entry.mode);
    let new_mode = new.map_or(0, |entry| entry.mode);
    let fields = mrml_runtime::mrml_format!(
        ":{old_mode:06o} {new_mode:06o} {} {} ",
        old_id.as_deref().unwrap_or(zero), new_id.as_deref().unwrap_or(zero),
    );
    if fields.len() > crate::diff::MAX_DIFF_OUTPUT.saturating_sub(output.len()) {
        return Err(RepositoryError::FileTooLarge);
    }
    output.try_push_str(&fields).map_err(patch_too_large)?;
    append_diff_status(output, status, nul)?;
    if let Some(old) = old
        && status == "R100"
    {
        append_path_field(output, &old.path, if nul { '\0' } else { '\t' }, quote_high)?;
    }
    append_listed_path(output, path, nul, quote_high)
}

fn append_diff_status(output: &mut Text, status: &str, nul: bool) -> Result<(), RepositoryError> {
    if output.len() + status.len() + 1 > crate::diff::MAX_DIFF_OUTPUT {
        return Err(RepositoryError::FileTooLarge);
    }
    output.try_push_str(status).map_err(|_| RepositoryError::FileTooLarge)?;
    output.try_push(if nul { '\0' } else { '\t' }).map_err(|_| RepositoryError::FileTooLarge)
}

fn append_name_status(
    output: &mut Text, entries: ComparedEntries<'_>, path: &str, nul: bool, quote_high: bool,
) -> Result<(), RepositoryError> {
    let status = match entries {
        (None, Some(_)) => "A",
        (Some(_), None) => "D",
        (Some(old), Some(new)) if old.path != new.path => "R100",
        (Some(_), Some(_)) => "M",
        (None, None) => return Err(RepositoryError::UnsupportedLayout),
    };
    append_diff_status(output, status, nul)?;
    if let Some(old) = entries.0
        && status == "R100"
    {
        append_path_field(output, &old.path, if nul { '\0' } else { '\t' }, quote_high)?;
    }
    append_listed_path(output, path, nul, quote_high)
}

const ZERO_OBJECT_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn patch_too_large<T>(_: T) -> RepositoryError { RepositoryError::FileTooLarge }

fn auto_crlf_text(bytes: &[u8]) -> bool {
    let (mut printable, mut controls) = (0usize, 0usize);
    for (i, byte) in bytes.iter().copied().enumerate() {
        match byte {
            0 => return false,
            b'\r' if bytes.get(i + 1) != Some(&b'\n') => return false,
            b'\r' | b'\n' => {}
            26 if i + 1 == bytes.len() => {}
            8 | 9 | 12 | 27 => printable += 1,
            1..=31 | 127 => controls += 1,
            _ => printable += 1,
        }
    }
    controls <= printable >> 7
}

fn config_profile(config: &str) -> Result<(), RepositoryError> {
    let mut section = "";
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .strip_suffix(']')
                .ok_or(RepositoryError::UnsupportedLayout)?;
            let family = section.split([' ', '\t', '.']).next().unwrap_or("");
            if ["[include", "[includeIf", "[diff", "[filter"]
                .iter()
                .any(|name| family.eq_ignore_ascii_case(name))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        } else if section.eq_ignore_ascii_case("[core")
            || section.eq_ignore_ascii_case("[extensions")
        {
            let (key, _) = line
                .split_once('=')
                .ok_or(RepositoryError::UnsupportedLayout)?;
            if ![
                "filemode",
                "ignorecase",
                "symlinks",
                "logallrefupdates",
                "bare",
                "autocrlf",
                "repositoryformatversion",
                "objectformat",
                "quotepath",
            ]
            .iter()
            .any(|name| key.trim().eq_ignore_ascii_case(name))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum StagedMetadataReport {
    NameOnly { nul: bool, exact_renames: bool },
    NameStatus { nul: bool, exact_renames: bool },
    Shortstat { exact_renames: bool },
    Numstat { nul: bool, exact_renames: bool },
    Summary { exact_renames: bool },
    StatSummary { width: usize, name_width: Option<usize>, row_count: Option<usize>, exact_renames: bool },
}

struct StatDirectory {
    #[cfg(windows)]
    path: Text,
    #[cfg(target_os = "linux")]
    root: DirectoryCapability,
}

impl StatDirectory {
    fn open(path: &str) -> Result<Self, RepositoryError> {
        Ok(Self {
            #[cfg(windows)]
            path: Text::from(path),
            #[cfg(target_os = "linux")]
            root: DirectoryCapability::open_root(path)?,
        })
    }

    fn try_open_regular(&self, relative: &str) -> Result<Option<File>, RepositoryError> {
        validate_worktree_path(relative)?;
        #[cfg(windows)]
        let file = File::try_open_regular(&join_path(&self.path, relative))?;
        #[cfg(target_os = "linux")]
        let file = self.root.try_open_regular(relative)?;
        Ok(file)
    }

    fn read_optional(
        &self,
        relative: &str,
        limit: usize,
    ) -> Result<Option<Vector<u8>>, RepositoryError> {
        self.try_open_regular(relative)?
            .map(|file| read_open_file_bounded(file, limit))
            .transpose()
    }

    fn read_raw_loose_ref(&self, relative: &str) -> Result<Option<Vector<u8>>, RepositoryError> {
        listing_path(relative)?;
        #[cfg(windows)]
        {
            // The optional open distinguishes an absent leaf from an I/O error.
            // Check one component at a time so a missing parent is also proved.
            let parent = relative.rsplit_once('/').ok_or(RepositoryError::InvalidReference)?.0;
            let mut pins = Vector::new();
            let mut directory = self.path.clone();
            for component in parent.split('/') {
                directory = join_path(&directory, component);
                let Some(pin) = File::try_pin_directory(&directory)? else { return Ok(None) };
                pins.push(pin);
            }
            return self.read_optional(relative, 4096);
        }
        #[cfg(target_os = "linux")]
        self.read_optional(relative, 4096)
    }
    fn read_required(&self, relative: &str, limit: usize) -> Result<Vector<u8>, RepositoryError> {
        validate_worktree_path(relative)?;
        #[cfg(windows)]
        let file = File::open_regular(&join_path(&self.path, relative))?;
        #[cfg(target_os = "linux")]
        let file = self
            .root
            .try_open_regular(relative)?
            .ok_or(FileError::OpenFailed)?;
        read_open_file_bounded(file, limit)
    }
}

pub(super) fn stat_path_selected(
    path: &str,
    selected: &[Text],
    ignore_case: bool,
) -> Result<bool, RepositoryError> {
    if selected.is_empty()
        || selected.iter().any(|spec| {
            spec.is_empty()
                || path == spec.as_str()
                || path
                    .strip_prefix(spec.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return Ok(true);
    }
    if ignore_case
        && selected.iter().any(|spec| {
            path.get(..spec.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(spec))
                && path
                    .get(spec.len()..)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok(false)
}

impl Repository {
    fn worktree_relative_prefix(&self, start: &str) -> Result<Text, RepositoryError> {
        let cwd = canonical_path(start)?;
        if cwd == self.worktree {
            Ok(Text::new())
        } else {
            let suffix = cwd
                .strip_prefix(self.worktree.as_str())
                .and_then(|rest| rest.strip_prefix(['/', '\\']))
                .ok_or(RepositoryError::InvalidWorktreePath)?;
            let prefix = Text::from(suffix).replace("\\", "/");
            literal_path(&prefix)?;
            Ok(prefix)
        }
    }

    /// Lists validated index records without resolving their objects or worktree paths.
    pub fn cached_index_listing_at(
        start: &str, stage: bool, nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::cached_index_listing(start, stage, nul, None)
    }

    /// Report the stage-zero index row for one ordinary primary-checkout path.
    pub fn exact_staged_index_row_at(start: &str, path: &str) -> Result<Text, RepositoryError> {
        if path.len() > MAX_LISTING_SELECTOR_BYTES {
            return Err(RepositoryError::FileTooLarge);
        }
        listing_path(path)?;
        if path.contains(['*', '?', '[', ':']) {
            return Err(RepositoryError::InvalidWorktreePath);
        }
        Self::cached_index_listing(start, true, true, Some(path))
    }

    fn cached_index_listing(
        start: &str, stage: bool, nul: bool, exact_path: Option<&str>,
    ) -> Result<Text, RepositoryError> {
        let (repo, directory) = Self::inspect_worktree_layout_at(start, true)?;
        if directory != repo.worktree || (exact_path.is_some() && repo.linked_admin.is_some()) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let config = repo.check_worktree_inspection_config()?;
        if config.starts_with(b"\xef\xbb\xbf") || config.contains(&0) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        let config = core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedLayout)?;
        config_profile(config)?;
        let quote_high = config_text_value(config, "core", "quotepath")
            .as_deref().map(diff_quote_high).transpose()?.unwrap_or(true);

        #[cfg(windows)]
        let mut pins = Vector::new();
        #[cfg(windows)]
        linked_write::pin(repo.worktree_admin(), &mut pins)?;
        let admin = StatDirectory::open(repo.worktree_admin())?;
        let Some(bytes) = admin.read_optional("index", MAX_INDEX_BYTES)? else {
            return Ok(Text::new());
        };
        let index = Index::parse_for_update(&bytes, repo.object_format, true)?;
        if index.entries.len() > MAX_INDEX_ENTRIES {
            return Err(RepositoryError::FileTooLarge);
        }

        let mut output = Text::new();
        let mut previous: Option<(&str, u8)> = None;
        for entry in &index.entries {
            let path = entry.path.as_str();
            listing_path(path)?;
            if !matches!(entry.mode, 0o100644 | 0o100755) || entry.id.is_zero()
                || previous.is_some_and(|(name, number)| {
                    name > path || (name == path && (number == 0 || number >= entry.stage))
                })
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            previous = Some((path, entry.stage));
            if let Some(selected) = exact_path {
                if below(path, selected).is_some() {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                if path != selected {
                    continue;
                }
                if entry.stage != 0 {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
            if stage {
                let prefix = mrml_runtime::mrml_format!("{:06o} {} {}\t", entry.mode, entry.id, entry.stage);
                output.try_push_str(&prefix).map_err(|_| RepositoryError::FileTooLarge)?;
            }
            append_listed_path(&mut output, path, nul, quote_high)?;
        }
        Ok(output)
    }

    pub fn staged_diff_raw_at(
        start: &str, paths: &[Text], nul: bool, exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        for key in [
            c"GIT_COMMON_DIR", c"GIT_OBJECT_DIRECTORY", c"GIT_ALTERNATE_OBJECT_DIRECTORIES",
            c"GIT_NAMESPACE", c"GIT_REPLACE_REF_BASE", c"GIT_GRAFT_FILE", c"GIT_SHALLOW_FILE",
            c"GIT_CONFIG", c"GIT_CONFIG_SYSTEM", c"GIT_DIFF_OPTS", c"GIT_LITERAL_PATHSPECS",
            c"GIT_GLOB_PATHSPECS", c"GIT_NOGLOB_PATHSPECS", c"GIT_ICASE_PATHSPECS",
        ] {
            if mrml_runtime::environment_variable_is_set(key) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let selectors = listing_selectors(paths)?;
        let repo = Self::discover_layout(start, true)?;
        let prefix = if paths.is_empty() { Text::new() } else { repo.worktree_relative_prefix(start)? };
        let selection = ListingSelection { prefix: &prefix, selectors: &selectors };
        #[cfg(windows)]
        let mut git_pins = Vector::new();
        #[cfg(windows)]
        linked_write::pin(&repo.git_dir, &mut git_pins)?;
        let common = StatDirectory::open(&repo.git_dir)?;
        let admin = StatDirectory::open(repo.worktree_admin())?;
        let config = common.read_required("config", 1 << 20)?;
        repo.stat_profile(&common)?;
        let read_global = || -> Result<Option<Text>, RepositoryError> {
            Ok(global_git_config_path().filter(|path| path_is_file(path))
                .map(|path| read_file_text_bounded(&path, 1 << 20)).transpose()?)
        };
        let global = read_global()?;
        let local = core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedLayout)?;
        config_profile(local)?;
        if let Some(global) = &global {
            config_profile(global)?;
        }
        let quote_path = config_text_value(local, "core", "quotepath")
            .or_else(|| global.as_deref().and_then(|text| config_text_value(text, "core", "quotepath")));
        let quote_high = quote_path.as_deref().map(diff_quote_high).transpose()?.unwrap_or(true);
        for marker in ["shallow", "info/grafts", "objects/info/alternates", "objects/info/http-alternates", "refs/replace"] {
            if common.read_optional(marker, MAX_INDEX_BYTES)?.is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let packed_refs = common.read_optional("packed-refs", MAX_PACKED_REFS_BYTES)?;
        if let Some(bytes) = &packed_refs {
            let packed = core::str::from_utf8(bytes).map_err(|_| RepositoryError::InvalidReference)?;
            if repo.parse_packed_reference_records(packed)?.iter().any(|(name, _, _)| name.starts_with("refs/replace/")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let read_head = || repo.stat_head_with_loose_reader(&common, &admin, |name| common.read_raw_loose_ref(name));
        let head = read_head()?;
        let index_image = admin.read_optional("index", MAX_INDEX_BYTES)?;
        let index = match &index_image {
            Some(bytes) => repo.parse_stat_index(bytes)?,
            None => Index::empty_with_format(repo.object_format),
        };
        validate_listing_index(&index)?;
        let mut base = Vector::new();
        let mut read_budget = MAX_READ_BYTES;
        let mut tree_budget = MAX_INDEX_ENTRIES;
        if let Some(id) = head.1 {
            repo.stat_tree(
                repo.read_commit(id)?.tree,
                "", 0, &mut tree_budget, &mut read_budget, &mut base, listing_path,
            )?;
        } else {
            // Only the validated absence of a symbolic local branch can supply
            // an empty baseline. Keep this new scope to primary repositories.
            let text = core::str::from_utf8(&head.0).map_err(|_| RepositoryError::InvalidHead)?;
            let record = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
            if repo.linked_admin.is_some()
                || !record.starts_with("ref: refs/heads/")
                || record.chars().any(char::is_control)
            {
                return Err(RepositoryError::InvalidHead);
            }
        }
        base.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

        let mut output = Text::new();
        let mut remaining_rows = MAX_STAT_ROWS;
        // An unborn branch has no source entries. Its additions use the raw
        // row limit, without spending the committed rename candidate budget.
        let pair_renames = exact_renames && head.1.is_some();
        let mut changes = Vector::new();
        let mut render = |(old, new): ComparedEntries<'_>| {
            let path = &new.or(old).ok_or(RepositoryError::UnsupportedLayout)?.path;
            if let Some(old) = old {
                repo.read_diff_blob(old, &mut read_budget)?;
            }
            if let Some(new) = new
                && old.is_none_or(|old| old.id != new.id)
            {
                repo.read_diff_blob(new, &mut read_budget)?;
            }
            append_staged_raw_row(&mut output, path, (old, new), repo.object_format, nul, quote_high)
        };
        let mut before = base.iter().peekable();
        let mut after = index.entries.iter().peekable();
        while before.peek().is_some() || after.peek().is_some() {
            use core::cmp::Ordering;
            let (old, new) = match (before.peek(), after.peek()) {
                (Some(old), Some(new)) => match old.path.as_bytes().cmp(new.path.as_bytes()) {
                    Ordering::Less => (before.next(), None),
                    Ordering::Greater => (None, after.next()),
                    Ordering::Equal => (before.next(), after.next()),
                },
                (Some(_), None) => (before.next(), None),
                (None, Some(_)) => (None, after.next()),
                (None, None) => break,
            };
            let path = &old.or(new).ok_or(RepositoryError::UnsupportedLayout)?.path;
            if !selection.relative(path).is_some_and(|local| selection.selects(local))
                || matches!((old, new), (Some(a), Some(b)) if a.id == b.id && a.mode == b.mode)
            {
                continue;
            }
            remaining_rows = remaining_rows.checked_sub(1).ok_or(RepositoryError::FileTooLarge)?;
            if pair_renames {
                changes.push((old, new));
            } else {
                render((old, new))?;
            }
        }
        if pair_renames {
            pair_exact_renames(&mut changes)?;
            // A verified pair takes the destination's original slot.
            for entries in changes {
                if entries.0.is_some() || entries.1.is_some() {
                    render(entries)?;
                }
            }
        }
        if head.1.is_none() {
            let current = Self::discover_layout(start, true)?;
            if current.linked_admin.is_some()
                || current.worktree != repo.worktree
                || current.git_dir != repo.git_dir
                || current.object_format != repo.object_format
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            #[cfg(target_os = "linux")]
            {
                let original = common.root.metadata()?;
                let original_admin = admin.root.metadata()?;
                let current_git = DirectoryCapability::open_root(&current.git_dir)?.metadata()?;
                if (original.device, original.inode) != (current_git.device, current_git.inode)
                    || (original_admin.device, original_admin.inode) != (current_git.device, current_git.inode)
                {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
        }
        if read_head()? != head
            || common.read_optional("packed-refs", MAX_PACKED_REFS_BYTES)? != packed_refs
            || admin.read_optional("index", MAX_INDEX_BYTES)? != index_image
            || common.read_required("config", 1 << 20)? != config
            || read_global()? != global
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(output)
    }
    /// List changed regular-file paths for one exact root or single-parent commit.
    pub fn commit_changed_names_at(start: &str, revision: &str, nul: bool) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, revision, nul, CommitFileListing::Names)
    }

    /// List changed regular-file statuses with bounded exact-content rename detection.
    pub fn commit_changed_name_status_at(
        start: &str, revision: &str, nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, revision, nul, CommitFileListing::ExactRenameStatus)
    }

    /// Compare regular-file statuses between two explicitly selected commits.
    pub fn compare_commit_name_status_at(
        start: &str, from: &str, to: &str, nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, to, nul, CommitFileListing::Compare { from, name_status: true, path: None })
    }

    /// List changed regular-file paths between two explicitly selected commits.
    pub fn compare_commit_names_at(
        start: &str, from: &str, to: &str, nul: bool,
    ) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, to, nul, CommitFileListing::Compare { from, name_status: false, path: None })
    }

    /// List changed paths or statuses under one literal path relative to the checkout directory.
    pub fn compare_commit_under_path_at(
        start: &str, from: &str, to: &str, nul: bool, name_status: bool, path: &Text,
    ) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, to, nul, CommitFileListing::Compare { from, name_status, path: Some(path) })
    }

    /// List changes in an exact two-parent commit relative to its first parent.
    pub fn first_parent_changed_files_at(
        start: &str, revision: &str, nul: bool, name_status: bool,
    ) -> Result<Text, RepositoryError> {
        Self::commit_changed_files_at(start, revision, nul, CommitFileListing::FirstParent { name_status })
    }

    fn commit_changed_files_at(
        start: &str, revision: &str, nul: bool, listing: CommitFileListing<'_>,
    ) -> Result<Text, RepositoryError> {
        for name in [
            "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE",
            "GIT_SHALLOW_FILE", "GIT_CONFIG_SYSTEM", "GIT_DIFF_OPTS",
        ] {
            if mrml_runtime::environment_variable(name).is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let (repo, _) = Self::inspect_worktree_at(start, true)?;
        let (prefix, selectors) = if let CommitFileListing::Compare { path: Some(path), .. } = &listing {
            if matches!(path.as_str(), "." | "./") {
                return Err(RepositoryError::InvalidWorktreePath);
            }
            (repo.worktree_relative_prefix(start)?, listing_selectors(core::slice::from_ref(*path))?)
        } else {
            (Text::new(), Vector::new())
        };
        let selection = ListingSelection { prefix: &prefix, selectors: &selectors };
        let id = ObjectId::parse_for(repo.object_format, revision)
            .ok_or(RepositoryError::InvalidReference)?;
        #[cfg(windows)]
        let mut git_pins = Vector::new();
        #[cfg(windows)]
        linked_write::pin(&repo.git_dir, &mut git_pins)?;
        let common = StatDirectory::open(&repo.git_dir)?;
        let config = common.read_required("config", 1 << 20)?;
        repo.stat_profile(&common)?;
        let read_global = || -> Result<Option<Text>, RepositoryError> {
            Ok(global_git_config_path().filter(|path| path_is_file(path))
                .map(|path| read_file_text_bounded(&path, 1 << 20)).transpose()?)
        };
        let global = read_global()?;
        let local = core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedLayout)?;
        config_profile(local)?;
        if let Some(global) = &global {
            config_profile(global)?;
        }
        let quote_path = config_text_value(local, "core", "quotepath")
            .or_else(|| global.as_deref().and_then(|text| config_text_value(text, "core", "quotepath")));
        let quote_high = quote_path.as_deref().map(diff_quote_high).transpose()?.unwrap_or(true);
        repo.prepare_exact_graph(MAX_READ_BYTES)?;

        let commit = repo.read_commit(id)?;
        let before_tree = match &listing {
            CommitFileListing::Compare { from, .. } => {
                let from = ObjectId::parse_for(repo.object_format, from)
                    .ok_or(RepositoryError::InvalidReference)?;
                Some(repo.read_commit(from)?.tree)
            }
            CommitFileListing::FirstParent { .. } => match &commit.parents[..] {
                [first, _] => Some(repo.read_commit(*first)?.tree),
                _ => return Err(RepositoryError::UnsupportedLayout),
            },
            _ => match &commit.parents[..] {
                [] => None,
                [parent] => Some(repo.read_commit(*parent)?.tree),
                _ => return Err(RepositoryError::UnsupportedLayout),
            },
        };
        let mut read_budget = MAX_READ_BYTES;
        let mut tree_budget = MAX_INDEX_ENTRIES;
        let mut load_tree = |tree: Option<ObjectId>| -> Result<Vector<IndexEntry>, RepositoryError> {
            let mut entries = Vector::new();
            if let Some(tree) = tree {
                repo.stat_tree(tree, "", 0, &mut tree_budget, &mut read_budget, &mut entries, listing_path)?;
            }
            entries.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
            Ok(entries)
        };
        let before = load_tree(before_tree)?;
        let after = load_tree(Some(commit.tree))?;
        let mut changes = Vector::new();
        for (old, new) in ordered_entry_pairs(&before, &after) {
            let entry = new.or(old).ok_or(RepositoryError::UnsupportedLayout)?;
            if !selection.relative(&entry.path).is_some_and(|path| selection.selects(path))
                || matches!((old, new), (Some(a), Some(b)) if a.id == b.id && a.mode == b.mode)
            {
                continue;
            }
            if changes.len() == MAX_STAT_ROWS {
                return Err(RepositoryError::FileTooLarge);
            }
            changes.push((old, new));
        }
        if matches!(listing, CommitFileListing::ExactRenameStatus) && before_tree.is_some() {
            pair_exact_renames(&mut changes)?;
        }
        let mut output = Text::new();
        for (old, new) in changes {
            let Some(entry) = new.or(old) else { continue };
            if let Some(old) = old {
                repo.read_diff_blob(old, &mut read_budget)?;
            }
            if let Some(new) = new
                && old.is_none_or(|old| old.id != new.id)
            {
                repo.read_diff_blob(new, &mut read_budget)?;
            }
            if !matches!(listing,
                CommitFileListing::Names
                    | CommitFileListing::FirstParent { name_status: false }
                    | CommitFileListing::Compare { name_status: false, .. }
            ) {
                append_name_status(&mut output, (old, new), &entry.path, nul, quote_high)?;
            } else {
                append_listed_path(&mut output, &entry.path, nul, quote_high)?;
            }
        }
        if common.read_required("config", 1 << 20)? != config || read_global()? != global {
            return Err(RepositoryError::CheckpointChanged);
        }
        Ok(output)
    }

    pub fn staged_diff_name_only_at(
        start: &str, paths: &[Text], nul: bool, exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        Self::staged_diff_metadata_at(start, paths, StagedMetadataReport::NameOnly { nul, exact_renames })
    }

    pub fn staged_diff_name_status_at(
        start: &str, paths: &[Text], nul: bool, exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        Self::staged_diff_metadata_at(start, paths, StagedMetadataReport::NameStatus { nul, exact_renames })
    }

    pub fn staged_diff_shortstat_at(
        start: &str, paths: &[Text], exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        Self::staged_diff_metadata_at(start, paths, StagedMetadataReport::Shortstat { exact_renames })
    }

    pub fn staged_diff_numstat_at(
        start: &str, paths: &[Text], nul: bool, exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        Self::staged_diff_metadata_at(start, paths, StagedMetadataReport::Numstat { nul, exact_renames })
    }

    pub fn staged_diff_summary_at(
        start: &str, paths: &[Text], exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        Self::staged_diff_metadata_at(start, paths, StagedMetadataReport::Summary { exact_renames })
    }

    pub fn staged_diff_stat_summary_at(
        start: &str, paths: &[Text], width: usize,
        name_width: Option<usize>, row_count: Option<usize>, exact_renames: bool,
    ) -> Result<Text, RepositoryError> {
        if !(40..=MAX_STAT_WIDTH).contains(&width)
            || name_width.is_some_and(|value| !(6..=128).contains(&value))
            || row_count.is_some_and(|value| !(1..=64).contains(&value))
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Self::staged_diff_metadata_at(
            start, paths, StagedMetadataReport::StatSummary { width, name_width, row_count, exact_renames },
        )
    }

    fn staged_diff_metadata_at(
        start: &str, paths: &[Text], report: StagedMetadataReport,
    ) -> Result<Text, RepositoryError> {
        for key in [
            c"GIT_COMMON_DIR", c"GIT_OBJECT_DIRECTORY", c"GIT_ALTERNATE_OBJECT_DIRECTORIES",
            c"GIT_NAMESPACE", c"GIT_REPLACE_REF_BASE", c"GIT_GRAFT_FILE", c"GIT_SHALLOW_FILE",
            c"GIT_CONFIG", c"GIT_CONFIG_SYSTEM", c"GIT_DIFF_OPTS", c"GIT_LITERAL_PATHSPECS",
            c"GIT_GLOB_PATHSPECS", c"GIT_NOGLOB_PATHSPECS", c"GIT_ICASE_PATHSPECS",
        ] {
            if mrml_runtime::environment_variable_is_set(key) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let selectors = listing_selectors(paths)?;
        let repo = Self::discover_layout(start, true)?;
        let prefix = if paths.is_empty() { Text::new() } else { repo.worktree_relative_prefix(start)? };
        let selection = ListingSelection { prefix: &prefix, selectors: &selectors };
        let common = StatDirectory::open(&repo.git_dir)?;
        let admin = StatDirectory::open(repo.worktree_admin())?;
        let config = common.read_required("config", 1 << 20)?;
        repo.stat_profile(&common)?;
        let read_global = || -> Result<Option<Text>, RepositoryError> {
            Ok(global_git_config_path().filter(|path| path_is_file(path))
                .map(|path| read_file_text_bounded(&path, 1 << 20)).transpose()?)
        };
        let global = read_global()?;
        let local = core::str::from_utf8(&config).map_err(|_| RepositoryError::UnsupportedLayout)?;
        config_profile(local)?;
        if let Some(global) = &global {
            config_profile(global)?;
        }
        let quote_path = config_text_value(local, "core", "quotepath")
            .or_else(|| global.as_deref().and_then(|text| config_text_value(text, "core", "quotepath")));
        let quote_high = quote_path.as_deref().map(diff_quote_high).transpose()?.unwrap_or(true);
        for marker in ["shallow", "info/grafts", "objects/info/alternates", "objects/info/http-alternates", "refs/replace"] {
            if common.read_optional(marker, MAX_INDEX_BYTES)?.is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        if let Some(bytes) = common.read_optional("packed-refs", MAX_PACKED_REFS_BYTES)? {
            let packed = core::str::from_utf8(&bytes).map_err(|_| RepositoryError::InvalidReference)?;
            if repo.parse_packed_reference_records(packed)?.iter().any(|(name, _, _)| name.starts_with("refs/replace/")) {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        let head = repo.stat_head(&common, &admin)?;
        let index_image = admin.read_optional("index", MAX_INDEX_BYTES)?;
        let index = match &index_image {
            Some(bytes) => repo.parse_stat_index(bytes)?,
            None => Index::empty_with_format(repo.object_format),
        };
        validate_listing_index(&index)?;
        let mut base = Vector::new();
        let mut read_budget = MAX_READ_BYTES;
        let mut tree_budget = MAX_INDEX_ENTRIES;
        repo.stat_tree(
            repo.read_commit(head.1.ok_or(RepositoryError::InvalidHead)?)?.tree,
            "", 0, &mut tree_budget, &mut read_budget, &mut base, listing_path,
        )?;
        base.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

        let mut output = Text::new();
        let mut edit_budget = MAX_EDIT_CELLS;
        let mut stat_rows = Vector::new();
        let (mut files, mut insertions, mut deletions) = (0usize, 0usize, 0usize);
        let numeric = matches!(report, StagedMetadataReport::Shortstat { .. } | StagedMetadataReport::Numstat { .. } | StagedMetadataReport::StatSummary { .. });
        let mut attribute_paths = Vector::new();
        if numeric {
            let root_attributes = ".gitattributes";
            if index.entry(root_attributes).is_some()
                || repo.read_tracked_worktree_file(root_attributes, 65536)?.is_some()
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            attribute_paths.push(Text::from(root_attributes));
        }
        let exact_renames = matches!(report,
            StagedMetadataReport::Shortstat { exact_renames: true }
                | StagedMetadataReport::Numstat { exact_renames: true, .. }
                | StagedMetadataReport::NameOnly { exact_renames: true, .. }
                | StagedMetadataReport::NameStatus { exact_renames: true, .. }
                | StagedMetadataReport::Summary { exact_renames: true }
                | StagedMetadataReport::StatSummary { exact_renames: true, .. }
        );
        let mut changes = Vector::new();
        let mut remaining_rows = MAX_STAT_ROWS;
        for (old, new) in ordered_entry_pairs(&base, &index.entries) {
            let path = &old.or(new).ok_or(RepositoryError::UnsupportedLayout)?.path;
            if !selection.relative(path).is_some_and(|local| selection.selects(local))
                || matches!((old, new), (Some(a), Some(b)) if a.id == b.id && a.mode == b.mode)
            {
                continue;
            }
            remaining_rows = remaining_rows.checked_sub(1).ok_or(RepositoryError::FileTooLarge)?;
            changes.push((old, new));
        }
        if exact_renames {
            pair_exact_renames(&mut changes)?;
        }
        for (old, new) in changes {
            let Some(entry) = new.or(old) else { continue };
            let path = &entry.path;
            let rename = match (old, new) {
                (Some(old), Some(new)) if old.path != new.path => Some((old, new)),
                _ => None,
            };
            match report {
                StagedMetadataReport::NameOnly { .. }
                | StagedMetadataReport::NameStatus { .. }
                | StagedMetadataReport::Summary { .. } => {
                    if let Some(old) = old {
                        repo.read_diff_blob(old, &mut read_budget)?;
                    }
                    if let Some(new) = new
                        && old.is_none_or(|old| old.id != new.id)
                    {
                        repo.read_diff_blob(new, &mut read_budget)?;
                    }
                    if let StagedMetadataReport::NameOnly { nul, .. } = report {
                        append_listed_path(&mut output, path, nul, quote_high)?;
                        continue;
                    }
                    if let StagedMetadataReport::NameStatus { nul, .. } = report {
                        append_name_status(&mut output, (old, new), path, nul, quote_high)?;
                    } else if let Some((old, new)) = rename {
                        let display = staged_rename_display(&old.path, &new.path, quote_high)?;
                        append_staged_rename_summary(&mut output, &display, old.mode, new.mode)?;
                    } else {
                        append_staged_summary_row(
                            &mut output, path, old.map(|entry| entry.mode), new.map(|entry| entry.mode), quote_high,
                        )?;
                    }
                }
                StagedMetadataReport::Shortstat { .. }
                | StagedMetadataReport::Numstat { .. }
                | StagedMetadataReport::StatSummary { .. } => {
                    repo.check_stat_attribute_directories(&index, path, &mut attribute_paths)?;
                    if let Some((old, _)) = rename {
                        repo.check_stat_attribute_directories(&index, &old.path, &mut attribute_paths)?;
                    }
                    let mut read_blob = |entry: &IndexEntry| repo.read_diff_blob(entry, &mut read_budget);
                    let before = old.map(&mut read_blob).transpose()?;
                    let same_blob = matches!((old, new), (Some(a), Some(b)) if a.id == b.id);
                    let after = if same_blob { None } else { new.map(&mut read_blob).transpose()? };
                    let before = before.as_deref().unwrap_or_default();
                    let after = if same_blob { before } else { after.as_deref().unwrap_or_default() };
                    if matches!(report, StagedMetadataReport::StatSummary { .. }) {
                        let display = if let Some((old, new)) = rename {
                            let display = staged_rename_display(&old.path, &new.path, quote_high)?;
                            append_staged_rename_summary(&mut output, &display, old.mode, new.mode)?;
                            display
                        } else {
                            append_staged_summary_row(
                                &mut output, path, old.map(|entry| entry.mode), new.map(|entry| entry.mode), quote_high,
                            )?;
                            stat_display_path(path, quote_high)?
                        };
                        stat_rows.push(crate::diff::StatRow::checked(
                            display, before, after, same_blob, &mut edit_budget,
                        )?);
                        continue;
                    }
                    let binary = crate::diff::git_numstat_binary(before, after)?;
                    if matches!(report, StagedMetadataReport::Shortstat { .. }) {
                        files = files.checked_add(1).ok_or(RepositoryError::FileTooLarge)?;
                        if !binary {
                            let (inserted, deleted) = crate::diff::git_numstat_counts(before, after, &mut edit_budget)?;
                            insertions = insertions.checked_add(inserted).ok_or(RepositoryError::FileTooLarge)?;
                            deletions = deletions.checked_add(deleted).ok_or(RepositoryError::FileTooLarge)?;
                        }
                        continue;
                    }
                    let counts = if binary {
                        Text::from("-\t-")
                    } else {
                        let (inserted, deleted) = crate::diff::git_numstat_counts(before, after, &mut edit_budget)?;
                        mrml_runtime::mrml_format!("{inserted}\t{deleted}")
                    };
                    let StagedMetadataReport::Numstat { nul, .. } = report else {
                        return Err(RepositoryError::UnsupportedLayout);
                    };
                    append_diff_status(&mut output, &counts, false)?;
                    match (nul, rename) {
                        (true, Some((old, new))) => {
                            // An empty path field marks the two following NUL-terminated paths.
                            append_listed_path(&mut output, "", true, false)?;
                            append_listed_path(&mut output, &old.path, true, false)?;
                            append_listed_path(&mut output, &new.path, true, false)?;
                        }
                        (false, Some((old, new))) => {
                            let display = staged_rename_display(&old.path, &new.path, quote_high)?;
                            if display.len() + 1 > crate::diff::MAX_DIFF_OUTPUT.saturating_sub(output.len()) {
                                return Err(RepositoryError::FileTooLarge);
                            }
                            output.try_push_str(&display).map_err(patch_too_large)?;
                            output.try_push('\n').map_err(patch_too_large)?;
                        }
                        (_, None) => append_listed_path(&mut output, path, nul, quote_high)?,
                    }
                }
            }
        }
        for attribute in attribute_paths {
            if base.binary_search_by(|entry| entry.path.as_bytes().cmp(attribute.as_bytes())).is_ok()
                || repo.read_tracked_worktree_file(&attribute, 65536)?.is_some()
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        if repo.stat_head(&common, &admin)? != head
            || admin.read_optional("index", MAX_INDEX_BYTES)? != index_image
            || common.read_required("config", 1 << 20)? != config
            || read_global()? != global
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        if matches!(report, StagedMetadataReport::Shortstat { .. }) {
            return crate::diff::render_shortstat(files, insertions, deletions)
                .ok_or(RepositoryError::FileTooLarge);
        }
        if let StagedMetadataReport::StatSummary { width, name_width, row_count, .. } = report {
            let mut stat = crate::diff::render_stat_with_limits(&stat_rows, Some(width), name_width, row_count)
                .ok_or(RepositoryError::FileTooLarge)?;
            if output.len() > crate::diff::MAX_DIFF_OUTPUT.saturating_sub(stat.len()) {
                return Err(RepositoryError::FileTooLarge);
            }
            stat.try_push_str(&output).map_err(patch_too_large)?;
            return Ok(stat);
        }
        Ok(output)
    }
    pub(super) fn stat_selection(&self, start: &str, paths: &[Text]) -> Result<Vector<Text>, RepositoryError> {
        let cwd = canonical_path(start)?;
        let prefix = if cwd == self.worktree {
            Text::new()
        } else {
            let suffix = cwd
                .strip_prefix(self.worktree.as_str())
                .and_then(|rest| rest.strip_prefix(['/', '\\']))
                .ok_or(RepositoryError::InvalidWorktreePath)?;
            let prefix = Text::from(suffix).replace("\\", "/");
            literal_path(&prefix)?;
            prefix
        };
        let mut selected = Vector::new();
        if paths.len() > 64 {
            return Err(RepositoryError::FileTooLarge);
        }
        for path in paths {
            let path = path.strip_suffix('/').unwrap_or(path);
            if path == "." {
                selected.push(prefix.clone());
                continue;
            }
            literal_path(path)?;
            selected.push(if prefix.is_empty() {
                Text::from(path)
            } else {
                mrml_runtime::mrml_format!("{prefix}/{path}")
            });
        }
        Ok(selected)
    }

    fn stat_profile(&self, common: &StatDirectory) -> Result<(), RepositoryError> {
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_EXTERNAL_DIFF",
            "GIT_ATTR_SOURCE",
        ] {
            if mrml_runtime::environment_variable(name).is_some() {
                return Err(RepositoryError::UnsupportedLayout);
            }
        }
        config_profile(&read_file_text_bounded(
            &join_path(&self.git_dir, "config"),
            1 << 20,
        )?)?;
        if let Some(path) = global_git_config_path()
            && path_is_file(&path)
        {
            config_profile(&read_file_text_bounded(&path, 1 << 20)?)?;
        }
        if common.try_open_regular("info/attributes")?.is_some() {
            return Err(RepositoryError::UnsupportedLayout);
        }
        if !matches!(
            self.config_value("core", "bare")?.as_deref(),
            Some("false") | None
        ) {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(())
    }

    fn parse_stat_index(&self, bytes: &[u8]) -> Result<Index, RepositoryError> {
        let index = Index::parse_for_update(bytes, self.object_format, true)?;
        if index.entries.len() > MAX_INDEX_ENTRIES {
            return Err(RepositoryError::FileTooLarge);
        }
        if index
            .entries
            .windows(2)
            .any(|pair| pair[0].path.as_bytes() >= pair[1].path.as_bytes())
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(index)
    }

    fn stat_attributes(
        &self,
        index: &Index,
        attrs: Option<&[u8]>,
    ) -> Result<Vector<Text>, RepositoryError> {
        let fallback;
        let attr_bytes = match (attrs, index.entry(".gitattributes")) {
            (Some(data), _) => data,
            (None, Some(entry)) if entry.stage == 0 && entry.mode == 0o100644 => {
                fallback = self.read_blob(entry.id)?;
                if fallback.len() > 65536 {
                    return Err(RepositoryError::FileTooLarge);
                }
                &fallback[..]
            }
            (None, Some(_)) => return Err(RepositoryError::UnsupportedLayout),
            _ => &[],
        };
        Ok(release_porcelain::release_attributes(attr_bytes)?
            .into_iter()
            .map(Text::from)
            .collect())
    }

    fn stat_ignore_case(&self) -> Result<bool, RepositoryError> {
        match self.config_value("core", "ignorecase")?.as_deref() {
            Some("true") => Ok(true),
            Some("false") | None => Ok(false),
            _ => Err(RepositoryError::UnsupportedLayout),
        }
    }

    fn check_stat_attribute_directories(
        &self,
        index: &Index,
        path: &str,
        checked_attributes: &mut Vector<Text>,
    ) -> Result<(), RepositoryError> {
        for (at, _) in path.match_indices('/') {
            let name = mrml_runtime::mrml_format!("{}/.gitattributes", &path[..at]);
            if checked_attributes.contains(&name) {
                continue;
            }
            if index.entry(&name).is_some()
                || self.read_tracked_worktree_file(&name, 65536)?.is_some()
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            checked_attributes.push(name);
        }
        Ok(())
    }

    pub fn staged_diff_stat_at(start: &str, paths: &[Text]) -> Result<Text, RepositoryError> {
        let mut rows = Vector::new();
        let mut edit_budget = MAX_EDIT_CELLS;
        Self::scan_staged_diff(start, paths, |diff, _, _| {
            rows.push(
                crate::diff::StatRow::new(
                    &diff.path,
                    diff.old.as_deref().unwrap_or(&[]),
                    diff.new.as_deref(),
                    &mut edit_budget,
                )
                .ok_or(RepositoryError::FileTooLarge)?,
            );
            Ok(())
        })?;
        crate::diff::render_stat(&rows).ok_or(RepositoryError::FileTooLarge)
    }

    #[cfg(windows)]
    pub fn staged_diff_detail_at(start: &str, paths: &[Text]) -> Result<Text, RepositoryError> {
        let mut output = Text::new();
        let mut edit_budget = MAX_EDIT_CELLS;
        Self::scan_staged_diff(start, paths, |diff, old_mode, new_mode| {
            // Detail encodes additions and deletions as 100644 and omits mode transitions.
            if old_mode.unwrap_or(0o100644) != new_mode.unwrap_or(0o100644) {
                return Err(RepositoryError::UnsupportedLayout);
            }
            append_detail(&mut output, diff, &mut edit_budget)
        })?;
        Ok(output)
    }

    fn scan_staged_diff(
        start: &str,
        paths: &[Text],
        mut on_change: impl FnMut(FileDiff, Option<u32>, Option<u32>) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let selected = repo.stat_selection(start, paths)?;
        let common = StatDirectory::open(&repo.git_dir)?;
        let admin = StatDirectory::open(repo.worktree_admin())?;
        repo.stat_profile(&common)?;
        let ignore_case = repo.stat_ignore_case()?;
        let head = repo.stat_head(&common, &admin)?;
        let index_image = admin.read_optional("index", MAX_INDEX_BYTES)?;
        let index = match &index_image {
            Some(bytes) => repo.parse_stat_index(bytes)?,
            None => Index::empty_with_format(repo.object_format),
        };
        let attrs = repo.read_tracked_worktree_file(".gitattributes", 65536)?;
        repo.stat_attributes(&index, attrs.as_deref())?;

        let mut base = Vector::new();
        let mut tree_budget = MAX_INDEX_ENTRIES;
        let mut read_budget = MAX_READ_BYTES;
        if let Some(id) = head.1 {
            repo.stat_tree(
                repo.read_commit(id)?.tree,
                "",
                0,
                &mut tree_budget,
                &mut read_budget,
                &mut base,
                literal_path,
            )?;
        }
        base.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

        let mut paths: Vector<_> = base
            .iter()
            .chain(index.entries.iter())
            .map(|entry| &entry.path)
            .collect();
        paths.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut previous = "";
        let mut remaining_rows = MAX_STAT_ROWS;
        let mut saw_add = false;
        let mut saw_delete = false;
        let mut checked_attributes = Vector::new();
        for path in paths {
            let path = path.as_str();
            if path == previous {
                continue;
            }
            previous = path;
            if !stat_path_selected(path, &selected, ignore_case)? {
                continue;
            }
            literal_path(path)?;
            repo.check_stat_attribute_directories(&index, path, &mut checked_attributes)?;
            let find = |entries: &[IndexEntry]| {
                entries
                    .binary_search_by(|entry| entry.path.as_str().cmp(path))
                    .ok()
            };
            let old = find(&base).map(|at| &base[at]);
            let new = find(&index.entries).map(|at| &index.entries[at]);
            if let Some(entry) = new
                && (entry.stage != 0 || !matches!(entry.mode, 0o100644 | 0o100755))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            if matches!((old, new), (Some(a), Some(b)) if a.id == b.id && a.mode == b.mode) {
                continue;
            }
            saw_add |= old.is_none();
            saw_delete |= new.is_none();
            if saw_add && saw_delete {
                return Err(RepositoryError::UnsupportedLayout);
            }
            remaining_rows = remaining_rows
                .checked_sub(1)
                .ok_or(RepositoryError::FileTooLarge)?;
            let mut read_blob = |entry: &IndexEntry| repo.read_diff_blob(entry, &mut read_budget);
            on_change(
                FileDiff {
                    path: Text::from(path),
                    old: old.map(&mut read_blob).transpose()?,
                    new: new.map(&mut read_blob).transpose()?,
                },
                old.map(|entry| entry.mode),
                new.map(|entry| entry.mode),
            )?;
        }
        if repo.stat_head(&common, &admin)? != head
            || admin.read_optional("index", MAX_INDEX_BYTES)? != index_image
            || repo.read_tracked_worktree_file(".gitattributes", 65536)? != attrs
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(())
    }

    fn read_diff_blob(
        &self,
        entry: &IndexEntry,
        read_budget: &mut usize,
    ) -> Result<Vector<u8>, RepositoryError> {
        let bytes = self.read_blob(entry.id)?;
        if bytes.len() > MAX_FILE {
            return Err(RepositoryError::FileTooLarge);
        }
        *read_budget = read_budget
            .checked_sub(bytes.len())
            .ok_or(RepositoryError::FileTooLarge)?;
        Ok(bytes)
    }

    fn stat_head(
        &self,
        common: &StatDirectory,
        admin: &StatDirectory,
    ) -> Result<(Vector<u8>, Option<ObjectId>), RepositoryError> {
        self.stat_head_with_loose_reader(common, admin, |name| common.read_optional(name, 4096))
    }

    fn stat_head_with_loose_reader(
        &self,
        common: &StatDirectory,
        admin: &StatDirectory,
        read_loose: impl FnOnce(&str) -> Result<Option<Vector<u8>>, RepositoryError>,
    ) -> Result<(Vector<u8>, Option<ObjectId>), RepositoryError> {
        let image = admin.read_required("HEAD", 4096)?;
        let value = core::str::from_utf8(&image)
            .map_err(|_| RepositoryError::InvalidHead)?
            .trim_end_matches(['\r', '\n']);
        let id = if let Some(reference) = value.strip_prefix("ref: ") {
            if !reference.starts_with("refs/heads/") {
                return Err(RepositoryError::InvalidHead);
            }
            validate_reference(reference)?;
            match read_loose(reference)? {
                Some(bytes) => {
                    let value = core::str::from_utf8(&bytes)
                        .map_err(|_| RepositoryError::InvalidReference)?;
                    Some(
                        ObjectId::parse_for(
                            self.object_format,
                            value.trim_end_matches(['\r', '\n']),
                        )
                        .ok_or(RepositoryError::InvalidReference)?,
                    )
                }
                None => match common.read_optional("packed-refs", MAX_PACKED_REFS_BYTES)? {
                    Some(bytes) => {
                        let text = core::str::from_utf8(&bytes)
                            .map_err(|_| RepositoryError::InvalidReference)?;
                        self.parse_packed_reference_records(text)?
                            .into_iter()
                            .find(|(name, _, _)| name == reference)
                            .map(|(_, id, _)| id)
                    }
                    None => None,
                },
            }
        } else {
            Some(
                ObjectId::parse_for(self.object_format, value)
                    .ok_or(RepositoryError::InvalidHead)?,
            )
        };
        Ok((image, id))
    }

    fn stat_tree(
        &self,
        id: ObjectId,
        prefix: &str,
        depth: usize,
        tree_budget: &mut usize,
        read_budget: &mut usize,
        out: &mut Vector<IndexEntry>,
        validate_path: fn(&str) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        if depth > MAX_DEPTH {
            return Err(RepositoryError::TooDeep);
        }
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Tree {
            return Err(RepositoryError::InvalidReference);
        }
        *read_budget = read_budget
            .checked_sub(object.contents.len())
            .ok_or(RepositoryError::FileTooLarge)?;
        let mut entries = parse_tree_with_format(&object.contents, self.object_format)?;
        *tree_budget = tree_budget
            .checked_sub(entries.len())
            .ok_or(RepositoryError::FileTooLarge)?;
        entries.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        if entries.windows(2).any(|pair| pair[0].name == pair[1].name) {
            return Err(RepositoryError::InvalidReference);
        }
        for entry in entries {
            let path = if prefix.is_empty() {
                entry.name
            } else {
                mrml_runtime::mrml_format!("{prefix}/{}", entry.name)
            };
            validate_path(&path)?;
            match entry.mode {
                0o40000 => {
                    self.stat_tree(entry.id, &path, depth + 1, tree_budget, read_budget, out, validate_path)?
                }
                0o100644 | 0o100755 => out.push(IndexEntry {
                    path,
                    id: entry.id,
                    mode: entry.mode,
                    size: 0,
                    stage: 0,
                }),
                _ => return Err(RepositoryError::UnsupportedFileType),
            }
        }
        Ok(())
    }

    pub fn worktree_diff_stat_at(start: &str, paths: &[Text]) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        let mut rows = Vector::new();
        let mut edit_budget = MAX_EDIT_CELLS;
        Self::scan_worktree_diff(&repo, start, paths, false, |diff, _, _| {
            rows.push(
                crate::diff::StatRow::new(
                    &diff.path,
                    diff.old.as_deref().unwrap_or(&[]),
                    diff.new.as_deref(),
                    &mut edit_budget,
                )
                .ok_or(RepositoryError::FileTooLarge)?,
            );
            Ok(())
        })?;
        crate::diff::render_stat(&rows).ok_or(RepositoryError::FileTooLarge)
    }

    #[cfg(windows)]
    pub fn linked_worktree_diff_at(
        start: &str,
        paths: &[Text],
        against_head: bool,
    ) -> Result<Text, RepositoryError> {
        let repo = Self::discover_layout(start, true)?;
        if repo.linked_admin.is_none() {
            return Err(RepositoryError::UnsupportedLayout);
        }

        let mut output = Text::new();
        let mut edit_budget = MAX_EDIT_CELLS;
        Self::scan_worktree_diff(
            &repo,
            start,
            paths,
            against_head,
            |diff, old_mode, new_mode| {
                // Detail encodes additions and deletions as 100644 and omits mode transitions.
                if old_mode.unwrap_or(0o100644) != new_mode.unwrap_or(0o100644) {
                    return Err(RepositoryError::UnsupportedLayout);
                }
                append_detail(&mut output, diff, &mut edit_budget)
            },
        )?;
        Ok(output)
    }

    fn scan_worktree_diff(
        repo: &Self,
        start: &str,
        paths: &[Text],
        against_head: bool,
        mut on_change: impl FnMut(FileDiff, Option<u32>, Option<u32>) -> Result<(), RepositoryError>,
    ) -> Result<(), RepositoryError> {
        let selected = repo.stat_selection(start, paths)?;
        let common = StatDirectory::open(&repo.git_dir)?;
        let admin = StatDirectory::open(repo.worktree_admin())?;
        repo.stat_profile(&common)?;
        let filemode = match repo.config_value("core", "filemode")?.as_deref() {
            Some("false") => false,
            Some("true") if !cfg!(windows) => true,
            None => !cfg!(windows),
            _ => return Err(RepositoryError::UnsupportedLayout),
        };
        let auto_crlf = match repo.config_value("core", "autocrlf")?.as_deref() {
            None => cfg!(windows),
            Some("false") => false,
            Some("true" | "input") => true,
            _ => return Err(RepositoryError::UnsupportedLayout),
        };
        let index_image = admin.read_required("index", MAX_INDEX_BYTES)?;
        let index = repo.parse_stat_index(&index_image)?;
        let attrs = repo.read_tracked_worktree_file(".gitattributes", 65536)?;
        let rules = repo.stat_attributes(&index, attrs.as_deref())?;
        let ignore_case = repo.stat_ignore_case()?;
        let mut remaining_rows = MAX_STAT_ROWS;
        let mut read_budget = MAX_READ_BYTES;
        let mut checked_attributes = Vector::new();
        let head = against_head
            .then(|| repo.stat_head(&common, &admin))
            .transpose()?;
        let mut base = Vector::new();
        if let Some((_, id)) = &head {
            let id = id.ok_or(RepositoryError::InvalidHead)?;
            let mut tree_budget = MAX_INDEX_ENTRIES;
            repo.stat_tree(
                repo.read_commit(id)?.tree,
                "",
                0,
                &mut tree_budget,
                &mut read_budget,
                &mut base,
                literal_path,
            )?;
            base.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        }
        let mut pairs: Vector<_> = index
            .entries
            .iter()
            .map(|entry| {
                let old = if against_head {
                    base.binary_search_by(|old| old.path.cmp(&entry.path))
                        .ok()
                        .map(|at| &base[at])
                } else {
                    Some(entry)
                };
                (&entry.path, old, Some(entry))
            })
            .collect();
        if against_head {
            pairs.extend(base.iter().filter_map(|entry| {
                index
                    .entries
                    .binary_search_by(|new| new.path.cmp(&entry.path))
                    .is_err()
                    .then_some((&entry.path, Some(entry), None))
            }));
            pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
        }
        let mut saw_add = false;
        let mut saw_delete = false;
        for (name, old_entry, indexed) in pairs {
            let path = name.as_str();
            if !stat_path_selected(path, &selected, ignore_case)? {
                continue;
            }
            literal_path(path)?;
            if indexed
                .is_some_and(|entry| entry.stage != 0 || !matches!(entry.mode, 0o100644 | 0o100755))
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            repo.check_stat_attribute_directories(&index, path, &mut checked_attributes)?;
            // A path removed from the index is deleted even if an untracked copy exists.
            let live = if indexed.is_some() {
                repo.read_tracked_worktree_file(path, MAX_FILE)?
            } else {
                None
            };
            read_budget = read_budget
                .checked_sub(live.as_ref().map_or(0, |bytes| bytes.len()))
                .ok_or(RepositoryError::FileTooLarge)?;
            #[cfg(target_os = "linux")]
            let mode_changed = if filemode && live.is_some() {
                let file = DirectoryCapability::open_root(&repo.worktree)?.open_regular(path)?;
                (file.metadata()?.mode & 0o100 != 0)
                    != indexed.is_some_and(|entry| entry.mode == 0o100755)
            } else {
                false
            };
            #[cfg(windows)]
            let mode_changed = {
                let _ = filemode;
                false
            };
            let forced_text = rules
                .iter()
                .any(|rule| release_porcelain::text_lf_rule(rule, path));
            if ignore_case
                && forced_text
                    != rules.iter().any(|rule| {
                        release_porcelain::text_lf_rule(rule, &name.to_ascii_lowercase())
                    })
            {
                return Err(RepositoryError::UnsupportedLayout);
            }
            let cleaned = live.as_deref().and_then(|bytes| {
                if bytes.windows(2).any(|pair| pair == b"\r\n")
                    && (forced_text || (auto_crlf && auto_crlf_text(bytes)))
                {
                    Some(clean_worktree_bytes(bytes, true))
                } else {
                    None
                }
            });
            let old_mode = old_entry.map(|entry| entry.mode);
            let new_mode = indexed.filter(|_| live.is_some()).map(|entry| {
                if mode_changed {
                    entry.mode ^ 0o111
                } else {
                    entry.mode
                }
            });
            let matches_old = |bytes: &Vector<u8>| {
                old_entry.is_some_and(|entry| {
                    ObjectId::blob_with_format(repo.object_format, bytes) == entry.id
                })
            };
            let read_blob =
                |entry: &IndexEntry, budget: &mut usize| repo.read_diff_blob(entry, budget);
            let new = if cleaned.is_some()
                && (forced_text
                    || !read_blob(
                        indexed.ok_or(RepositoryError::UnsupportedLayout)?,
                        &mut read_budget,
                    )?
                    .windows(2)
                    .any(|pair| pair == b"\r\n"))
            {
                cleaned
            } else {
                live
            };
            if old_mode == new_mode && (new.as_ref().is_some_and(matches_old) || new.is_none()) {
                continue;
            }
            if against_head {
                saw_add |= old_entry.is_none();
                saw_delete |= new.is_none();
                if saw_add && saw_delete {
                    return Err(RepositoryError::UnsupportedLayout);
                }
            }
            remaining_rows = remaining_rows
                .checked_sub(1)
                .ok_or(RepositoryError::FileTooLarge)?;
            let old = old_entry
                .map(|entry| read_blob(entry, &mut read_budget))
                .transpose()?;
            on_change(
                FileDiff {
                    path: Text::from(path),
                    old,
                    new,
                },
                old_mode,
                new_mode,
            )?;
        }
        if (against_head && Some(repo.stat_head(&common, &admin)?) != head)
            || repo.read_tracked_worktree_file(".gitattributes", 65536)? != attrs
            || admin.read_required("index", MAX_INDEX_BYTES)? != index_image
        {
            return Err(RepositoryError::UnsupportedLayout);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use self::std::fs;

    #[test]
    fn diff_metadata_absence_and_invalid_paths_are_distinct() {
        let base = join_path(
            &mrml_runtime::temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-diff-metadata-{}", mrml_runtime::process_id()),
        );
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let suffix = if format == ObjectFormat::Sha1 {
                "sha1"
            } else {
                "sha256"
            };
            let path = join_path(&base, suffix);
            let repo = Repository::init_with_format(&path, format).unwrap();
            let metadata = StatDirectory::open(&repo.git_dir).unwrap();
            assert!(
                metadata
                    .read_optional("index", MAX_INDEX_BYTES)
                    .unwrap()
                    .is_none()
            );
            assert!(metadata.read_optional("../outside", 32).is_err());
            create_dir_all(&join_path(&repo.git_dir, "not-a-file")).unwrap();
            assert!(metadata.read_optional("not-a-file", 32).is_err());
            assert!(
                Repository::staged_diff_stat_at(&path, &[])
                    .unwrap()
                    .is_empty()
            );

            write_file(&join_path(&path, "tracked"), b"base\n").unwrap();
            let paths = Vector::from([Text::from("tracked")]);
            repo.stage(&paths).unwrap();
            let base_commit = repo
                .commit("base", "Fixture", "fixture@example.invalid", 1)
                .unwrap();
            write_file(&join_path(&path, "tracked"), b"staged\n").unwrap();
            repo.stage(&paths).unwrap();
            let expected = Repository::staged_diff_stat_at(&path, &[]).unwrap();
            assert!(expected.contains("1 insertion(+)") && expected.contains("1 deletion(-)"));

            let head = metadata.read_required("HEAD", 4096).unwrap();
            let branch = core::str::from_utf8(&head)
                .unwrap()
                .trim_end()
                .strip_prefix("ref: ")
                .unwrap();
            write_file(
                &join_path(&repo.git_dir, "packed-refs"),
                mrml_runtime::mrml_format!("{base_commit} {branch}\n").as_bytes(),
            )
            .unwrap();
            fs::remove_file(join_path(&repo.git_dir, branch).as_str()).unwrap();
            assert_eq!(
                Repository::staged_diff_stat_at(&path, &[]).unwrap(),
                expected
            );

            #[cfg(target_os = "linux")]
            {
                use self::std::os::unix::fs::PermissionsExt;
                let index_path = join_path(repo.worktree_admin(), "index");
                let linked = join_path(&base, &mrml_runtime::mrml_format!("{suffix}-linked"));
                let private = join_path(&repo.git_dir, "worktrees/diff");
                create_dir_all(&private).unwrap();
                create_dir_all(&linked).unwrap();
                let marker = join_path(&linked, ".git");
                write_file(
                    &marker,
                    mrml_runtime::mrml_format!("gitdir: {private}\n").as_bytes(),
                )
                .unwrap();
                write_file(&join_path(&private, "gitdir"), marker.as_bytes()).unwrap();
                write_file(&join_path(&private, "commondir"), b"../..\n").unwrap();
                write_file(&join_path(&private, "HEAD"), &head).unwrap();
                let linked_index = join_path(&private, "index");
                fs::copy(index_path.as_str(), linked_index.as_str()).unwrap();
                write_file(&join_path(&linked, "tracked"), b"staged\n").unwrap();
                write_file(&join_path(&path, "tracked"), b"primary\nonly\n").unwrap();
                repo.stage(&paths).unwrap();
                assert_ne!(
                    Repository::staged_diff_stat_at(&path, &[]).unwrap(),
                    expected
                );
                assert_eq!(
                    Repository::staged_diff_stat_at(&linked, &[]).unwrap(),
                    expected
                );
                assert!(
                    Repository::worktree_diff_stat_at(&linked, &[])
                        .unwrap()
                        .is_empty()
                );
                write_file(&join_path(&linked, "tracked"), b"linked working\n").unwrap();
                assert_eq!(
                    Repository::worktree_diff_stat_at(&linked, &[]).unwrap(),
                    expected
                );

                let index_path = linked_index;
                let permission = fs::metadata(index_path.as_str()).unwrap().permissions();
                fs::set_permissions(index_path.as_str(), fs::Permissions::from_mode(0)).unwrap();
                let ambient = fs::File::open(index_path.as_str());
                let result = Repository::staged_diff_stat_at(&linked, &[]);
                fs::set_permissions(index_path.as_str(), permission).unwrap();
                // Privileged test runners can still read mode 000. The non-root fixture must
                // observe EACCES and an error, rather than the result for an absent index.
                if let Err(error) = ambient {
                    assert_eq!(error.kind(), self::std::io::ErrorKind::PermissionDenied);
                    assert!(result.is_err());
                    self::std::println!("{suffix}: unreadable index refused");
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
            }
        }
        mrml_runtime::remove_dir_all(&base).unwrap();
    }
}
