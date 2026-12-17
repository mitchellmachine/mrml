//! Canonical ref and symbolic HEAD records carried by mirror statements.

use mrml_git::FullRefName;
use mrml_git_core::{ObjectFormat, ObjectId};

pub(crate) const MAX_INVENTORY_BYTES: usize = 1024 * 1024;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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

pub(super) fn parse_head_branch(input: &str) -> Result<FullRefName> {
    let head = FullRefName::parse(input).map_err(|_| "invalid symbolic HEAD")?;
    if !head.as_str().starts_with("refs/heads/") {
        return Err("HEAD must name a branch".into());
    }
    Ok(head)
}

pub(super) fn parse_inventory_refs(format: ObjectFormat, refs: &str) -> Result<Vec<(FullRefName, ObjectId)>> {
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

pub(super) fn parse_inventory_id(format: ObjectFormat, hex: &str) -> Result<ObjectId> {
    let id = ObjectId::parse_for(format, hex)
        .filter(|id| !id.is_zero())
        .ok_or("invalid mirror ref object ID")?;
    if id.to_hex().as_str() != hex {
        return Err("noncanonical mirror ref object ID".into());
    }
    Ok(id)
}
