//! Pure interpretation of caller-supplied HEAD and ref inventory text.

use mrml_git::FullRefName;
use mrml_git_core::{ObjectFormat, ObjectId};

#[path = "mirror_ref_inventory.rs"]
mod mirror_ref_inventory;

#[cfg(test)]
pub(super) use mirror_ref_inventory::MAX_INVENTORY_BYTES;
pub use mirror_ref_inventory::parse_snapshot_inventory;
use mirror_ref_inventory::{parse_head_branch, parse_inventory_id, parse_inventory_refs};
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
