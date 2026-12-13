use mrml_runtime::{Text, Vector};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileDiff {
    pub path: Text,
    pub old: Option<Vector<u8>>,
    pub new: Option<Vector<u8>>,
}

pub const MAX_DIFF_OUTPUT: usize = 16 << 20;
const MAX_PATCH_FILE: usize = 256 << 10;

struct DiffOutput {
    text: Text,
    limit: usize,
}

impl core::fmt::Write for DiffOutput {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        if value.len() > self.limit.saturating_sub(self.text.len()) {
            return Err(core::fmt::Error);
        }
        self.text.try_push_str(value).map_err(|_| core::fmt::Error)
    }
}

impl FileDiff {
    #[cfg(windows)]
    pub(crate) fn unified_bounded(&self, budget: &mut usize, output_limit: usize) -> Option<Text> {
        let old = self.old.as_deref().unwrap_or(&[]);
        let new = self.new.as_deref().unwrap_or(&[]);
        if let Some((old, new)) = text_pair(old, new) {
            charge_edit_cells(old, new, budget)?;
        }
        self.unified(output_limit)
    }

    pub fn unified(&self, output_limit: usize) -> Option<Text> {
        use core::fmt::Write as _;
        let mut output = DiffOutput {
            text: Text::new(),
            limit: output_limit.min(MAX_DIFF_OUTPUT),
        };
        writeln!(output, "diff --mrml a/{0} b/{0}", self.path).ok()?;
        match (&self.old, &self.new) {
            (None, Some(_)) => output.write_str("new file mode 100644\n").ok()?,
            (Some(_), None) => output.write_str("deleted file mode 100644\n").ok()?,
            _ => {}
        }
        let old = self.old.as_deref().unwrap_or(&[]);
        let new = self.new.as_deref().unwrap_or(&[]);
        let Some((old_text, new_text)) = text_pair(old, new) else {
            writeln!(output, "Binary files a/{0} and b/{0} differ", self.path).ok()?;
            return Some(output.text);
        };
        if self.old.is_some() {
            writeln!(output, "--- a/{}", self.path).ok()?;
        } else {
            output.write_str("--- /dev/null\n").ok()?;
        }
        if self.new.is_some() {
            writeln!(output, "+++ b/{}", self.path).ok()?;
        } else {
            output.write_str("+++ /dev/null\n").ok()?;
        }
        let old_lines = lines(old_text);
        let new_lines = lines(new_text);
        writeln!(
            output,
            "@@ -1,{} +1,{} @@",
            old_lines.len(),
            new_lines.len()
        )
        .ok()?;
        for (kind, line) in edit_script(&old_lines, &new_lines) {
            output.write_char(kind).ok()?;
            output.write_str(line).ok()?;
            if !line.ends_with('\n') {
                output.write_char('\n').ok()?;
            }
        }
        Some(output.text)
    }
}

pub(crate) fn git_numstat_counts(
    old: &[u8], new: &[u8], budget: &mut usize,
) -> Result<(usize, usize), crate::RepositoryError> {
    let (old, new) = checked_patch_text(old, new)?;
    let edits = checked_line_edits(old, new, budget)?;
    Ok((
        edits.iter().filter(|&&(kind, _)| kind == '+').count(),
        edits.iter().filter(|&&(kind, _)| kind == '-').count(),
    ))
}

fn git_is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8000)].contains(&0)
}

/// Recognize only Git's default byte-based binary classification.
pub(crate) fn git_numstat_binary(old: &[u8], new: &[u8]) -> Result<bool, crate::RepositoryError> {
    check_patch_file_sizes(old, new)?;
    Ok(git_is_binary(old) || git_is_binary(new))
}

fn check_patch_file_sizes(old: &[u8], new: &[u8]) -> Result<(), crate::RepositoryError> {
    if old.len() > MAX_PATCH_FILE || new.len() > MAX_PATCH_FILE {
        return Err(crate::RepositoryError::FileTooLarge);
    }
    Ok(())
}

fn checked_patch_text<'a>(
    old: &'a [u8], new: &'a [u8],
) -> Result<(&'a str, &'a str), crate::RepositoryError> {
    use crate::RepositoryError;
    check_patch_file_sizes(old, new)?;
    let (old, new) = text_pair(old, new).ok_or(RepositoryError::UnsupportedFileType)?;
    if old.chars().chain(new.chars()).any(|c| c.is_control() && !matches!(c, '\t' | '\n')) {
        return Err(RepositoryError::UnsupportedFileType);
    }
    Ok((old, new))
}

fn checked_line_edits<'a>(
    old: &'a str, new: &'a str, budget: &mut usize,
) -> Result<Vector<(char, &'a str)>, crate::RepositoryError> {
    use crate::RepositoryError;
    const MAX_PATCH_LINES: usize = 2048;
    if old == new {
        return Ok(Vector::new());
    }
    charge_edit_cells(old, new, budget).ok_or(RepositoryError::FileTooLarge)?;
    if old.split_inclusive('\n').count() > MAX_PATCH_LINES
        || new.split_inclusive('\n').count() > MAX_PATCH_LINES
    {
        return Err(RepositoryError::FileTooLarge);
    }
    unique_line_edits(&lines(old), &lines(new)).ok_or(RepositoryError::UnsupportedLayout)
}

// Admit only an edit with one ordered alignment of all common lines.
fn unique_line_edits<'a>(old: &[&'a str], new: &[&'a str]) -> Option<Vector<(char, &'a str)>> {
    let mut ordered_new: Vector<_> = new.iter().copied().enumerate().collect();
    ordered_new.sort_unstable_by(|(_, a), (_, b)| a.cmp(b));
    let mut edits = Vector::new();
    let (mut old_start, mut new_start) = (0, 0);
    for (old_at, &line) in old.iter().enumerate() {
        let at = ordered_new.partition_point(|&(_, candidate)| candidate < line);
        let Some(&(new_at, candidate)) = ordered_new.get(at).filter(|&&(_, candidate)| candidate == line) else {
            continue;
        };
        if new_at < new_start || ordered_new.get(at + 1).is_some_and(|&(_, next)| next == candidate) {
            return None;
        }
        edits.extend(old[old_start..old_at].iter().map(|&line| ('-', line)));
        edits.extend(new[new_start..new_at].iter().map(|&line| ('+', line)));
        edits.push((' ', line));
        old_start = old_at + 1;
        new_start = new_at + 1;
    }
    edits.extend(old[old_start..].iter().map(|&line| ('-', line)));
    edits.extend(new[new_start..].iter().map(|&line| ('+', line)));
    Some(edits)
}

fn text_pair<'a>(old: &'a [u8], new: &'a [u8]) -> Option<(&'a str, &'a str)> {
    if old.contains(&0) || new.contains(&0) {
        return None;
    }
    Some((
        core::str::from_utf8(old).ok()?,
        core::str::from_utf8(new).ok()?,
    ))
}

fn charge_edit_cells(old: &str, new: &str, budget: &mut usize) -> Option<()> {
    let old_len = old.split_inclusive('\n').count();
    let new_len = new.split_inclusive('\n').count();
    let cells = (old_len + 1).checked_mul(new_len + 1)?;
    if cells > MAX_EDIT_CELLS {
        return None;
    }
    *budget = budget.checked_sub(cells)?;
    Some(())
}

fn lines(text: &str) -> Vector<&str> {
    if text.is_empty() {
        return Vector::new();
    }
    text.split_inclusive('\n').collect()
}

const MAX_EDIT_CELLS: usize = 4_000_000;

fn edit_script<'a>(old: &[&'a str], new: &[&'a str]) -> Vector<(char, &'a str)> {
    if old
        .len()
        .checked_mul(new.len())
        .is_none_or(|cells| cells > MAX_EDIT_CELLS)
    {
        let mut result = Vector::new();
        result.extend(old.iter().map(|line| ('-', *line)));
        result.extend(new.iter().map(|line| ('+', *line)));
        return result;
    }
    let width = new.len() + 1;
    let mut table = Vector::new();
    table.resize((old.len() + 1) * width, 0u32);
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            table[i * width + j] = if old[i] == new[j] {
                table[(i + 1) * width + j + 1] + 1
            } else {
                table[(i + 1) * width + j].max(table[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut result = Vector::new();
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            result.push((' ', old[i]));
            i += 1;
            j += 1;
        } else if j < new.len()
            && (i == old.len() || table[i * width + j + 1] >= table[(i + 1) * width + j])
        {
            result.push(('+', new[j]));
            j += 1;
        } else {
            result.push(('-', old[i]));
            i += 1;
        }
    }
    result
}

pub(crate) struct StatRow {
    path: Text,
    count: StatCount,
}

enum StatCount {
    Text { inserted: usize, deleted: usize },
    Binary { old: usize, new: usize },
    BinaryModeOnly,
}

impl StatRow {
    pub(crate) fn checked(
        path: Text, old: &[u8], new: &[u8], same_blob: bool, budget: &mut usize,
    )
        -> Result<Self, crate::RepositoryError>
    {
        let count = if git_numstat_binary(old, new)? {
            if same_blob {
                StatCount::BinaryModeOnly
            } else {
                StatCount::Binary { old: old.len(), new: new.len() }
            }
        } else {
            let (inserted, deleted) = git_numstat_counts(old, new, budget)?;
            StatCount::Text { inserted, deleted }
        };
        Ok(Self { path, count })
    }

    pub(crate) fn new(
        path: &str,
        old: &[u8],
        new: Option<&[u8]>,
        budget: &mut usize,
    ) -> Option<Self> {
        let new = new.unwrap_or(&[]);
        let binary = |bytes: &[u8]| bytes[..bytes.len().min(8000)].contains(&0);
        let count = if binary(old) || binary(new) {
            StatCount::Binary {
                old: old.len(),
                new: new.len(),
            }
        } else if old == new {
            StatCount::Text {
                inserted: 0,
                deleted: 0,
            }
        } else {
            let old = core::str::from_utf8(old).ok()?;
            let new = core::str::from_utf8(new).ok()?;
            charge_edit_cells(old, new, budget)?;
            let (mut inserted, mut deleted) = (0, 0);
            for (op, _) in edit_script(&lines(old), &lines(new)) {
                inserted += usize::from(op == '+');
                deleted += usize::from(op == '-');
            }
            StatCount::Text { inserted, deleted }
        };
        Some(Self {
            path: Text::from(path),
            count,
        })
    }
}

pub(crate) fn render_stat(rows: &[StatRow]) -> Option<Text> {
    render_stat_with_limits(rows, None, None, None)
}

pub(crate) fn render_stat_with_limits(
    rows: &[StatRow], width: Option<usize>, name_limit: Option<usize>, row_limit: Option<usize>,
) -> Option<Text> {
    use core::fmt::Write;
    let mut out = DiffOutput {
        text: Text::new(),
        limit: MAX_DIFF_OUTPUT,
    };
    if rows.is_empty() {
        return Some(out.text);
    }
    let visible = &rows[..row_limit.unwrap_or(rows.len()).min(rows.len())];
    let max_name = visible.iter().map(|row| row.path.len()).max()?;
    let max_changes = visible
        .iter()
        .try_fold(0usize, |maximum, row| match row.count {
            StatCount::Text { inserted, deleted } => Some(maximum.max(inserted.checked_add(deleted)?)),
            StatCount::Binary { .. } | StatCount::BinaryModeOnly => Some(maximum),
        })?;
    let digits = mrml_runtime::mrml_format!("{max_changes}").len();
    let has_binary = visible.iter().any(|row| !matches!(row.count, StatCount::Text { .. }));
    let digits = if has_binary { digits.max(3) } else { digits };
    let (name_width, graph_columns) = if let Some(width) = width {
        let text_columns = digits.checked_add(max_changes)?.checked_add(1)?;
        let binary_columns = visible.iter().filter_map(|row| match row.count {
            StatCount::Binary { old, new } => Some(binary_stat_graph(old, new).len()),
            StatCount::BinaryModeOnly => Some("Bin".len()),
            StatCount::Text { .. } => None,
        }).max().unwrap_or(0);
        let requested_name = max_name.min(name_limit.unwrap_or(max_name));
        let unscaled_name = width
            .checked_sub(text_columns.max(binary_columns).checked_add(5)?)
            .filter(|&available| {
                requested_name <= available
                    || (name_limit.is_none()
                        && available >= width - width / 4
                        && (!has_binary || text_columns <= binary_columns))
            });
        if let Some(available) = unscaled_name {
            (requested_name.min(available), None)
        } else {
            // When text graphs compete with long names, reserve three eighths
            // of the display for graph columns and their numeric field.
            let name_width = requested_name.min(width - width * 3 / 8);
            let columns = width.checked_sub(name_width)?.checked_sub(digits + 6)?;
            if columns < 2 || max_changes <= columns || name_width + binary_columns + 4 > width {
                return None;
            }
            (name_width, Some(columns))
        }
    } else {
        (max_name, None)
    };
    for row in visible {
        if row.path.len() > name_width {
            // The ASCII tail rule does not cover quoted names or paired labels.
            if row.path.starts_with('"') || row.path.contains(" => ") {
                return None;
            }
            let tail_width = name_width.checked_sub(3)?;
            let tail = stat_filename_tail(&row.path, tail_width)?;
            write!(out, " ...{tail:<tail_width$} | ").ok()?;
        } else {
            write!(out, " {:<name_width$} | ", row.path.as_str()).ok()?;
        }
        match row.count {
            StatCount::Text { inserted, deleted } => {
                let total = inserted.checked_add(deleted)?;
                let (plus, minus) = match graph_columns {
                    Some(columns) => scale_stat_graph(inserted, deleted, columns, max_changes)?,
                    None => (inserted, deleted),
                };
                if name_width + digits + plus + minus + 5 > width.unwrap_or(80) {
                    return None;
                }
                write!(out, "{total:>digits$}").ok()?;
                if total != 0 {
                    out.write_char(' ').ok()?;
                    for _ in 0..plus {
                        out.write_char('+').ok()?;
                    }
                    for _ in 0..minus {
                        out.write_char('-').ok()?;
                    }
                }
                out.write_char('\n').ok()?;
            }
            StatCount::Binary { old, new } => {
                let graphic = binary_stat_graph(old, new);
                writeln!(out, "{graphic}").ok()?;
            }
            StatCount::BinaryModeOnly => {
                out.write_str("Bin\n").ok()?;
            }
        }
    }
    if visible.len() != rows.len() {
        out.write_str(" ...\n").ok()?;
    }
    let mut inserted_total = 0usize;
    let mut deleted_total = 0usize;
    for row in rows {
        if let StatCount::Text { inserted, deleted } = row.count {
            inserted_total = inserted_total.checked_add(inserted)?;
            deleted_total = deleted_total.checked_add(deleted)?;
        }
    }
    write_stat_summary(&mut out, rows.len(), inserted_total, deleted_total).ok()?;
    Some(out.text)
}

fn scale_stat_graph(
    inserted: usize, deleted: usize, columns: usize, maximum: usize,
) -> Option<(usize, usize)> {
    let span = columns.checked_sub(1)?;
    let scale = |count: usize| -> Option<usize> {
        if count == 0 {
            return Some(0);
        }
        count.checked_mul(span)?.checked_div(maximum)?.checked_add(1)
    };
    let mut plus = scale(inserted)?;
    let mut minus = scale(deleted)?;
    let scaled_total = scale(inserted.checked_add(deleted)?)?;
    // The independent sides can round up past the scaled total. Deduct
    // the extra column from the larger side, or from insertions on a tie,
    // while keeping a marker on both nonempty sides.
    let marks = plus.checked_add(minus)?;
    if marks > scaled_total && marks > 2 {
        if inserted >= deleted {
            plus = plus.checked_sub(1)?;
        } else {
            minus = minus.checked_sub(1)?;
        }
    }
    Some((plus, minus))
}
fn binary_stat_graph(old: usize, new: usize) -> Text {
    mrml_runtime::mrml_format!("Bin {old} -> {new} bytes")
}

fn stat_filename_tail(path: &str, columns: usize) -> Option<&str> {
    let tail = path.get(path.len().checked_sub(columns)?..)?;
    Some(tail.find('/').map_or(tail, |at| &tail[at..]))
}

pub(crate) fn render_shortstat(files: usize, inserted: usize, deleted: usize) -> Option<Text> {
    let mut out = DiffOutput { text: Text::new(), limit: MAX_DIFF_OUTPUT };
    if files != 0 {
        write_stat_summary(&mut out, files, inserted, deleted).ok()?;
    }
    Some(out.text)
}

fn write_stat_summary(
    out: &mut DiffOutput, files: usize, inserted_total: usize, deleted_total: usize,
) -> core::fmt::Result {
    use core::fmt::Write as _;
    let plural = |count| if count == 1 { "" } else { "s" };
    write!(out, " {files} file{} changed", plural(files))?;
    if inserted_total != 0 || deleted_total == 0 {
        write!(
            out,
            ", {inserted_total} insertion{}(+)",
            plural(inserted_total)
        )?;
    }
    if deleted_total != 0 || inserted_total == 0 {
        write!(
            out,
            ", {deleted_total} deletion{}(-)",
            plural(deleted_total)
        )?;
    }
    out.write_char('\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unified_output_respects_remaining_capacity() {
        let patch = FileDiff {
            path: "note.txt".into(),
            old: None,
            new: Some(Vector::from(*b"note\n")),
        };
        let size = patch.unified(MAX_DIFF_OUTPUT).unwrap().len();
        assert!(patch.unified(size - 1).is_none());
        assert_eq!(patch.unified(size).unwrap().len(), size);
    }

    #[test]
    fn emits_line_edits_and_binary_marker() {
        let patch = FileDiff {
            path: "a.txt".into(),
            old: Some(Vector::from(*b"one\ntwo\n")),
            new: Some(Vector::from(*b"one\nthree\n")),
        }
        .unified(MAX_DIFF_OUTPUT).unwrap();
        assert!(patch.contains(" one\n"));
        assert!(patch.contains("-two\n"));
        assert!(patch.contains("+three\n"));
        let binary = FileDiff {
            path: "b".into(),
            old: Some(Vector::from([0u8])),
            new: Some(Vector::from([1u8])),
        }
        .unified(MAX_DIFF_OUTPUT).unwrap();
        assert!(binary.contains("Binary files"));
    }
}
