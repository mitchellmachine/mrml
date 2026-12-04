use mrml_runtime::{Text, Vector};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileDiff {
    pub path: Text,
    pub old: Option<Vector<u8>>,
    pub new: Option<Vector<u8>>,
}

impl FileDiff {
    #[cfg(windows)]
    pub(crate) fn unified_bounded(&self, budget: &mut usize) -> Option<Text> {
        let old = self.old.as_deref().unwrap_or(&[]);
        let new = self.new.as_deref().unwrap_or(&[]);
        if let Some((old, new)) = text_pair(old, new) {
            charge_edit_cells(old, new, budget)?;
        }
        Some(self.unified())
    }

    pub fn unified(&self) -> Text {
        let mut output = mrml_runtime::mrml_format!("diff --mrml a/{0} b/{0}\n", self.path);
        match (&self.old, &self.new) {
            (None, Some(_)) => output.push_str("new file mode 100644\n"),
            (Some(_), None) => output.push_str("deleted file mode 100644\n"),
            _ => {}
        }
        let old = self.old.as_deref().unwrap_or(&[]);
        let new = self.new.as_deref().unwrap_or(&[]);
        let Some((old_text, new_text)) = text_pair(old, new) else {
            output.push_str(&mrml_runtime::mrml_format!(
                "Binary files a/{0} and b/{0} differ\n",
                self.path
            ));
            return output;
        };
        let old_lines = lines(old_text);
        let new_lines = lines(new_text);
        output.push_str(&mrml_runtime::mrml_format!(
            "--- {}\n+++ {}\n",
            if self.old.is_some() {
                mrml_runtime::mrml_format!("a/{}", self.path)
            } else {
                Text::from("/dev/null")
            },
            if self.new.is_some() {
                mrml_runtime::mrml_format!("b/{}", self.path)
            } else {
                Text::from("/dev/null")
            }
        ));
        output.push_str(&mrml_runtime::mrml_format!(
            "@@ -1,{} +1,{} @@\n",
            old_lines.len(),
            new_lines.len()
        ));
        let script = edit_script(&old_lines, &new_lines);
        for (kind, line) in script {
            output.push(kind);
            output.push_str(line);
            if !line.ends_with('\n') {
                output.push('\n');
            }
        }
        output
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
    let mut out = Text::new();
    if rows.is_empty() {
        return Some(out);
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
                    out.push(' ');
                    for _ in 0..inserted {
                        out.push('+');
                    }
                    for _ in 0..deleted {
                        out.push('-');
                    }
                }
                inserted_total += inserted;
                deleted_total += deleted;
                out.push('\n');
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
    out.push('\n');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn emits_line_edits_and_binary_marker() {
        let patch = FileDiff {
            path: "a.txt".into(),
            old: Some(Vector::from(*b"one\ntwo\n")),
            new: Some(Vector::from(*b"one\nthree\n")),
        }
        .unified();
        assert!(patch.contains(" one\n"));
        assert!(patch.contains("-two\n"));
        assert!(patch.contains("+three\n"));
        let binary = FileDiff {
            path: "b".into(),
            old: Some(Vector::from([0u8])),
            new: Some(Vector::from([1u8])),
        }
        .unified();
        assert!(binary.contains("Binary files"));
    }
}
