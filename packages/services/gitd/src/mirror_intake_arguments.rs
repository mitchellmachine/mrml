//! Shared argument declarations for the standalone developer intake tools.

use mrml_git::ObjectFormat;
use super::mirror_intake_assessment::{Bound, Declared};

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn generation(value: &str) -> Option<u64> {
    decimal(value).filter(|number| *number != 0 && number.to_string() == value)
}

/// Parse a caller-declared active generation, including a declared empty selection.
pub(super) fn parse_active_generation(value: &str) -> Option<Option<u64>> {
    if value == "none" { Some(None) } else { generation(value).map(Some) }
}

pub struct DeclaredTransition {
    pub expected_active: Option<u64>,
    pub proposed: u64,
}

impl DeclaredTransition {
    pub fn parse(expected_active: &str, proposed: &str) -> Option<Self> {
        let expected_active = parse_active_generation(expected_active)?;
        let proposed = generation(proposed)?;
        if expected_active.is_some_and(|previous| proposed <= previous) {
            return None;
        }
        Some(Self { expected_active, proposed })
    }
}

fn bound(value: &str) -> Option<Bound> {
    match value {
        "unused" => Some(Bound::Unused),
        "unknown" => Some(Bound::Unknown),
        _ => decimal(value).map(Bound::Upper),
    }
}

pub fn parse(args: &[String]) -> Option<Declared> {
    let ([format, pack, decoded, objects, largest, decoder, index], capacity) =
        args.split_first_chunk::<7>()?;
    let format = match format.as_str() {
        "sha1" => ObjectFormat::Sha1,
        "sha256" => ObjectFormat::Sha256,
        _ => return None,
    };
    let scratch_capacity = match capacity {
        [] => None,
        [bytes, slots] => Some((decimal(bytes)?, decimal(slots)?)),
        _ => return None,
    };
    let decoder = bound(decoder)?;
    let index = bound(index)?;
    if decoder == Bound::Unused || (format == ObjectFormat::Sha256 && index != Bound::Unused) {
        return None;
    }
    Some(Declared {
        format,
        pack: decimal(pack)?,
        decoded: decimal(decoded)?,
        objects: decimal(objects)?,
        largest: decimal(largest)?,
        decoder,
        index,
        scratch_capacity,
    })
}

fn scratch_margin(required: u64, declared: Option<u64>) -> String {
    match declared {
        Some(limit) if limit >= required => format!("remaining:{}", limit - required),
        Some(limit) => format!("short:{}", required - limit),
        None => "unknown".to_owned(),
    }
}

pub fn scratch_margins(
    separator: &str,
    required_bytes: u64,
    required_slots: u64,
    capacity: Option<(u64, u64)>,
) -> String {
    let (declared_bytes, declared_slots) = capacity.unzip();
    let bytes = scratch_margin(required_bytes, declared_bytes);
    let slots = scratch_margin(required_slots, declared_slots);
    format!("{separator}scratch_bytes_margin={bytes}{separator}scratch_slots_margin={slots}")
}
