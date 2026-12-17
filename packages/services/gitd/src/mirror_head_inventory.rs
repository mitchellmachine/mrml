//! Pure interpretation of caller-supplied HEAD and ref inventory text.

use mrml_git::FullRefName;
use mrml_git_core::{ObjectFormat, ObjectId};

pub(super) const MAX_INVENTORY_BYTES: usize = 1024 * 1024;
const MAX_HEAD_RECORD_BYTES: usize = 1024;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// HEAD as described by caller-supplied text and ref rows.
#[derive(Debug, PartialEq, Eq)]
pub enum DeclaredHead {
    Symbolic { branch: FullRefName, tip: ObjectId },
    SymbolicWithoutRef { branch: FullRefName },
    Detached { tip: ObjectId },
    Absent,
}

impl std::fmt::Display for DeclaredHead {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "mirror-head-inventory-v1 result=ok input=unverified object=unchecked {}", self.fields())
    }
}

impl DeclaredHead {
    /// Fields for a caller that supplies its own version and provenance labels.
    pub fn fields(&self) -> impl std::fmt::Display + '_ {
        HeadFields(self)
    }
}

struct HeadFields<'a>(&'a DeclaredHead);

impl std::fmt::Display for HeadFields<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            DeclaredHead::Symbolic { branch, tip } => write!(
                out, "head_state=symbolic-declared head={} tip={}", branch.as_str(), tip.to_hex(),
            ),
            DeclaredHead::SymbolicWithoutRef { branch } => {
                write!(out, "head_state=symbolic-no-ref-row head={}", branch.as_str())
            }
            DeclaredHead::Detached { tip } => write!(out, "head_state=detached tip={}", tip.to_hex()),
            DeclaredHead::Absent => out.write_str("head_state=absent"),
        }
    }
}

/// Classifies supplied metadata without opening a repository or assessing eligibility.
/// None represents an omitted HEAD input. An empty refs input supplies no rows.
pub fn inspect_declared_head(
    format: ObjectFormat,
    refs: &str,
    head: Option<&str>,
) -> Result<DeclaredHead> {
    let inventory = if refs.is_empty() { Vec::new() } else { parse_inventory_refs(format, refs)? };
    let Some(head) = head else {
        return Ok(DeclaredHead::Absent);
    };
    if head.len() > MAX_HEAD_RECORD_BYTES {
        return Err("HEAD record exceeds size limit".into());
    }
    let head = head.strip_suffix('\n').ok_or("missing HEAD line ending")?;
    let symbolic = head.strip_prefix("ref: ").or_else(|| head.starts_with("refs/").then_some(head));
    if let Some(branch) = symbolic {
        let branch = parse_head_branch(branch)?;
        let tip = inventory.iter().find_map(|(name, id)| (name == &branch).then_some(*id));
        return Ok(match tip {
            Some(tip) => DeclaredHead::Symbolic { branch, tip },
            None => DeclaredHead::SymbolicWithoutRef { branch },
        });
    }
    Ok(DeclaredHead::Detached { tip: parse_inventory_id(format, head)? })
}

/// Parses the canonical source inventory carried by a snapshot statement.
pub fn parse_snapshot_inventory(
    format: ObjectFormat,
    refs: &str,
    head: &str,
) -> Result<(FullRefName, Vec<(FullRefName, ObjectId)>)> {
    let head = parse_head_branch(head.strip_suffix('\n').ok_or("missing HEAD line ending")?)?;
    let inventory = parse_inventory_refs(format, refs)?;
    if !inventory.iter().any(|(reference, _)| *reference == head) {
        return Err("invalid snapshot branch inventory".into());
    }
    Ok((head, inventory))
}

fn parse_head_branch(input: &str) -> Result<FullRefName> {
    let head = FullRefName::parse(input).map_err(|_| "invalid symbolic HEAD")?;
    if !head.as_str().starts_with("refs/heads/") {
        return Err("HEAD must name a branch".into());
    }
    Ok(head)
}

fn parse_inventory_refs(format: ObjectFormat, refs: &str) -> Result<Vec<(FullRefName, ObjectId)>> {
    if refs.len() > MAX_INVENTORY_BYTES || !refs.ends_with('\n') || refs.contains('\r') {
        return Err("mirror refs must have bounded canonical LF rows".into());
    }
    let mut inventory = Vec::new();
    let mut previous = "";
    for line in refs.lines() {
        let (name, hex) = line.split_once(' ').ok_or("invalid ref row")?;
        let reference = FullRefName::parse(name).map_err(|_| "invalid ref name")?;
        if name <= previous || name.starts_with("refs/replace/") {
            return Err("refs must be sorted, distinct and exclude replacements".into());
        }
        previous = name;
        let id = parse_inventory_id(format, hex)?;
        inventory.push((reference, id));
    }
    Ok(inventory)
}

fn parse_inventory_id(format: ObjectFormat, hex: &str) -> Result<ObjectId> {
    let id = ObjectId::parse_for(format, hex)
        .filter(|id| !id.is_zero())
        .ok_or("invalid mirror ref object ID")?;
    if id.to_hex().as_str() != hex {
        return Err("noncanonical mirror ref object ID".into());
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_head_records_without_the_final_lf() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tip = ObjectId::from_bytes(format, &[0x11; 32][..format.hash_len()])
                .unwrap()
                .to_hex();
            let refs = format!("refs/heads/main {tip}\n");
            for head in ["ref: refs/heads/main", tip.as_str()] {
                let error = inspect_declared_head(format, &refs, Some(head)).unwrap_err();
                assert_eq!(error.to_string(), "missing HEAD line ending");
            }
        }
    }
}
