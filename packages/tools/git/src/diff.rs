use mrml_runtime::{Text, Vector};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileDiff {
    pub path: Text,
    pub old: Option<Vector<u8>>,
    pub new: Option<Vector<u8>>,
}

pub const MAX_DIFF_OUTPUT: usize = 16 << 20;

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
}

impl StatRow {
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
    use core::fmt::Write;
    let mut out = DiffOutput {
        text: Text::new(),
        limit: MAX_DIFF_OUTPUT,
    };
    if rows.is_empty() {
        return Some(out.text);
    }
    let max_name = rows.iter().map(|row| row.path.len()).max()?;
    let max_changes = rows
        .iter()
        .filter_map(|row| match row.count {
            StatCount::Text { inserted, deleted } => Some(inserted + deleted),
            StatCount::Binary { .. } => None,
        })
        .max()
        .unwrap_or(0);
    let digits = mrml_runtime::mrml_format!("{max_changes}").len();
    let digits = if rows
        .iter()
        .any(|row| matches!(row.count, StatCount::Binary { .. }))
    {
        digits.max(3)
    } else {
        digits
    };
    let (mut inserted_total, mut deleted_total) = (0, 0);
    for row in rows {
        write!(out, " {:<max_name$} | ", row.path.as_str()).ok()?;
        match row.count {
            StatCount::Text { inserted, deleted } => {
                let total = inserted + deleted;
                if max_name + digits + total + 5 > 80 {
                    return None;
                }
                write!(out, "{total:>digits$}").ok()?;
                if total != 0 {
                    out.write_char(' ').ok()?;
                    for _ in 0..inserted {
                        out.write_char('+').ok()?;
                    }
                    for _ in 0..deleted {
                        out.write_char('-').ok()?;
                    }
                }
                inserted_total += inserted;
                deleted_total += deleted;
                out.write_char('\n').ok()?;
            }
            StatCount::Binary { old, new } => {
                writeln!(out, "Bin {old} -> {new} bytes").ok()?;
            }
        }
    }
    let plural = |count| if count == 1 { "" } else { "s" };
    write!(out, " {} file{} changed", rows.len(), plural(rows.len())).ok()?;
    if inserted_total != 0 || deleted_total == 0 {
        write!(
            out,
            ", {inserted_total} insertion{}(+)",
            plural(inserted_total)
        )
        .ok()?;
    }
    if deleted_total != 0 || inserted_total == 0 {
        write!(
            out,
            ", {deleted_total} deletion{}(-)",
            plural(deleted_total)
        )
        .ok()?;
    }
    out.write_char('\n').ok()?;
    Some(out.text)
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
