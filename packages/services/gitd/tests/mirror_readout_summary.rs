//! Decode captured Gitd readouts for an offline consumer.

use std::fmt;
use std::num::NonZeroU64;
use std::str::Split;

pub const MAX_TRANSCRIPT_BYTES: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    TooLarge,
    UnknownRecord,
    Duplicate,
    InvalidStatus,
    InvalidInventory,
    InvalidPreview,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Sha1,
    Sha256,
}

impl Format {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Changed,
    Unchanged,
}

impl Change {
    fn label(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Capture<T> {
    Missing,
    Unavailable,
    Reported(T),
}

impl<T: Copy> Capture<T> {
    fn input_label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Unavailable => "unavailable",
            Self::Reported(_) => "reported",
        }
    }

    fn reported(self) -> Option<T> {
        match self {
            Self::Reported(value) => Some(value),
            Self::Missing | Self::Unavailable => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Status {
    format: Format,
    generation: Option<NonZeroU64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Inventory {
    format: Format,
    previous: NonZeroU64,
    candidate: NonZeroU64,
    previous_refs: NonZeroU64,
    candidate_refs: NonZeroU64,
    added: u64,
    moved: u64,
    removed: u64,
    unchanged: u64,
    refs: Change,
    head: Change,
}

/// A bounded summary of independent captures. It carries no observed authority.
#[derive(Debug, PartialEq, Eq)]
pub struct SummaryV1 {
    status: Option<Status>,
    inventory: Capture<Inventory>,
    preview: Capture<Change>,
}

impl SummaryV1 {
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        if input.len() > MAX_TRANSCRIPT_BYTES {
            return Err(ParseError::TooLarge);
        }

        let mut summary = Self {
            status: None,
            inventory: Capture::Missing,
            preview: Capture::Missing,
        };
        for line in input.lines() {
            let mut fields = line.split(' ');
            match fields.next().unwrap_or_default() {
                _ if line.starts_with("repository=") => {
                    if summary.status.is_some() {
                        return Err(ParseError::Duplicate);
                    }
                    summary.status = Some(parse_status(line).ok_or(ParseError::InvalidStatus)?);
                }
                "mirror-ref-counts-v1" => {
                    if summary.inventory != Capture::Missing {
                        return Err(ParseError::Duplicate);
                    }
                    summary.inventory = parse_inventory(fields).ok_or(ParseError::InvalidInventory)?;
                }
                "mirror-intake-preview-compare-v1" => {
                    if summary.preview != Capture::Missing {
                        return Err(ParseError::Duplicate);
                    }
                    summary.preview = parse_preview(fields).ok_or(ParseError::InvalidPreview)?;
                }
                _ => return Err(ParseError::UnknownRecord),
            }
        }
        Ok(summary)
    }
}

fn value<'a>(fields: &mut Split<'a, char>, key: &str) -> Option<&'a str> {
    fields.next()?.strip_prefix(key).filter(|value| !value.is_empty())
}

fn number(fields: &mut Split<'_, char>, key: &str) -> Option<u64> {
    decimal(value(fields, key)?)
}

fn decimal(value: &str) -> Option<u64> {
    if (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

fn parse_status(line: &str) -> Option<Status> {
    let mut fields = line.split(' ');
    let repository = value(&mut fields, "repository=")?;
    let (owner, name) = repository.split_once('/')?;
    let part = |text: &str| {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if repository.len() > 257 || !part(owner) || !part(name) {
        return None;
    }
    let format = Format::parse(value(&mut fields, "object_format=")?)?;
    let generation = match value(&mut fields, "generation=")? {
        "none" => None,
        generation => Some(NonZeroU64::new(decimal(generation)?)?),
    };
    fields.next().is_none().then_some(Status { format, generation })
}

fn parse_inventory(mut fields: Split<'_, char>) -> Option<Capture<Inventory>> {
    match value(&mut fields, "result=")? {
        "invalid-previous" | "invalid-candidate" | "usage" => {
            return fields.eq(["input=unverified"]).then_some(Capture::Unavailable);
        }
        "ok" => {}
        _ => return None,
    }

    let format = Format::parse(value(&mut fields, "format=")?)?;
    let previous = NonZeroU64::new(number(&mut fields, "previous=")?)?;
    let candidate = NonZeroU64::new(number(&mut fields, "candidate=")?)?;
    let previous_refs = NonZeroU64::new(number(&mut fields, "previous_refs=")?)?;
    let candidate_refs = NonZeroU64::new(number(&mut fields, "candidate_refs=")?)?;
    let added = number(&mut fields, "added=")?;
    let moved = number(&mut fields, "moved=")?;
    let removed = number(&mut fields, "removed=")?;
    let unchanged = number(&mut fields, "unchanged=")?;
    let head = match value(&mut fields, "head_changed=")? {
        "true" => Change::Changed,
        "false" => Change::Unchanged,
        _ => return None,
    };

    let common = moved.checked_add(unchanged)?;
    if previous >= candidate
        || common.checked_add(removed)? != previous_refs.get()
        || common.checked_add(added)? != candidate_refs.get()
        || !fields.eq(["input=unverified"])
    {
        return None;
    }

    let refs = if added == 0 && moved == 0 && removed == 0 {
        Change::Unchanged
    } else {
        Change::Changed
    };
    Some(Capture::Reported(Inventory {
        format, previous, candidate, previous_refs, candidate_refs,
        added, moved, removed, unchanged, refs, head,
    }))
}

fn parse_preview(mut fields: Split<'_, char>) -> Option<Capture<Change>> {
    let result = value(&mut fields, "result=")?;
    for label in [
        "input=declared", "selection=unchecked", "object=unchecked", "backing=unverified",
        "admission=not-assessed",
    ] {
        if fields.next()? != label {
            return None;
        }
    }
    if result == "usage" {
        return fields.next().is_none().then_some(Capture::Unavailable);
    }
    let changed = value(&mut fields, "changed=")?;
    if fields.next().is_some() {
        return None;
    }
    match result {
        "equal" if changed == "none" => Some(Capture::Reported(Change::Unchanged)),
        "different" if valid_preview_changes(changed) => Some(Capture::Reported(Change::Changed)),
        _ => None,
    }
}

/// Compare the shared declarations of exactly one counts record and candidate preview.
/// Repository identity and storage authority cannot be inferred from these records.
pub fn verify_intake_pair(input: &str) -> Result<String, &'static str> {
    if input.len() > MAX_TRANSCRIPT_BYTES {
        return Err("input-too-large");
    }
    let lines = input.lines().collect::<Vec<_>>();
    let [counts, preview] = lines.as_slice() else {
        return Err("expected-counts-and-preview");
    };
    let counts = counts.strip_prefix("mirror-ref-counts-v1 ").ok_or("invalid-inventory")?;
    let inventory = parse_inventory(counts.split(' ')).ok_or("invalid-inventory")?
        .reported().ok_or("unavailable-inventory")?;
    let transition = parse_candidate_preview(preview).ok_or("invalid-candidate-preview")?;
    if inventory.format != transition.format
        || inventory.previous.get() != transition.previous
        || inventory.candidate.get() != transition.candidate
    {
        return Err("conflicting-transition");
    }
    Ok(format!(
        "inventory_refs={} inventory_head={} inventory_format={} previous_generation={} \
         candidate_generation={} capacity_result={} scratch_bytes_margin={} scratch_slots_margin={} \
         association=unchecked object=unchecked \
         backing=unverified admission=not-assessed",
        inventory.refs.label(), inventory.head.label(), inventory.format.label(),
        inventory.previous, inventory.candidate, transition.capacity,
        transition.bytes_margin, transition.slots_margin,
    ))
}

struct CandidatePreview<'a> {
    format: Format,
    previous: u64,
    candidate: u64,
    capacity: &'static str,
    bytes_margin: &'a str,
    slots_margin: &'a str,
}

fn parse_candidate_preview(line: &str) -> Option<CandidatePreview<'_>> {
    let mut fields = line.split(' ');
    if !fields.by_ref().take(7).eq([
        "mirror-intake-preview-v1", "result=preview", "input=declared", "selection=unchecked",
        "object=unchecked", "backing=unverified", "admission=not-assessed",
    ]) {
        return None;
    }
    let format = Format::parse(value(&mut fields, "format=")?)?;
    let previous = number(&mut fields, "expected_active_generation=")?;
    let candidate = number(&mut fields, "proposed_generation=")?;
    if previous == 0 || previous >= candidate
        || fields.next()? != "inventory_side=candidate"
        || number(&mut fields, "inventory_generation=")? != candidate
        || fields.next()? != "head_state=symbolic-declared"
    {
        return None;
    }
    let branch = value(&mut fields, "head=")?.strip_prefix("refs/heads/")?;
    let tip = value(&mut fields, "tip=")?;
    let width = match format {
        Format::Sha1 => 40,
        Format::Sha256 => 64,
    };
    if branch.is_empty() || tip.len() != width || tip.bytes().all(|byte| byte == b'0')
        || !tip.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }

    let capacity = match value(&mut fields, "capacity_result=")? {
        "within-logical-limits" => "within-logical-limits",
        "over-limit" => "over-limit",
        "indeterminate" => "indeterminate",
        _ => return None,
    };
    let bytes = number(&mut fields, "scratch_bytes=")?;
    let slots = number(&mut fields, "scratch_file_slots=")?;
    let bytes_limit = preview_limit(value(&mut fields, "declared_scratch_bytes=")?)?;
    let slots_limit = preview_limit(value(&mut fields, "declared_scratch_slots=")?)?;
    if bytes_limit.is_some() != slots_limit.is_some() || slots == 0 || bytes < slots {
        return None;
    }
    let short = bytes_limit.is_some_and(|limit| limit < bytes)
        || slots_limit.is_some_and(|limit| limit < slots);
    if short && capacity != "over-limit" {
        return None;
    }
    if capacity == "over-limit" {
        value(&mut fields, "exceeded=")?;
        if number(&mut fields, "required=")? <= number(&mut fields, "limit=")? {
            return None;
        }
    }
    let bytes_margin = value(&mut fields, "scratch_bytes_margin=")?;
    let slots_margin = value(&mut fields, "scratch_slots_margin=")?;
    if !matches_margin(bytes_margin, bytes, bytes_limit)
        || !matches_margin(slots_margin, slots, slots_limit)
        || fields.next().is_some()
    {
        return None;
    }
    Some(CandidatePreview { format, previous, candidate, capacity, bytes_margin, slots_margin })
}

fn preview_limit(text: &str) -> Option<Option<u64>> {
    if text == "unknown" { Some(None) } else { decimal(text).map(Some) }
}

fn matches_margin(text: &str, required: u64, limit: Option<u64>) -> bool {
    match limit {
        None => text == "unknown",
        Some(limit) => {
            let (label, distance) = match limit.checked_sub(required) {
                Some(spare) => ("remaining:", spare),
                None => ("short:", required - limit),
            };
            text.strip_prefix(label).and_then(decimal) == Some(distance)
        }
    }
}

#[derive(Default)]
struct CaptureBinding<'a> {
    repository: Option<&'a str>,
    format: Option<Format>,
    generation: Option<NonZeroU64>,
    refs: Option<[u8; 32]>,
    head: Option<[u8; 32]>,
}

fn declared<'a, T>(
    fields: &mut Split<'a, char>,
    key: &str,
    parse: impl FnOnce(&'a str) -> Option<T>,
) -> Option<Option<T>> {
    match value(fields, key)? {
        "unknown" => Some(None),
        value => parse(value).map(Some),
    }
}

fn binding_repository(value: &str) -> Option<&str> {
    let (owner, name) = value.split_once('/')?;
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && !part.ends_with('.')
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    (value.len() <= 257 && valid_part(owner) && valid_part(name)).then_some(value)
}

fn binding_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn parse_capture_binding(line: &str) -> Option<CaptureBinding<'_>> {
    let mut fields = line.split(' ');
    if fields.next()? != "mirror-candidate-binding-v1" {
        return None;
    }
    let binding = CaptureBinding {
        repository: declared(&mut fields, "repository=", binding_repository)?,
        format: declared(&mut fields, "object_format=", Format::parse)?,
        generation: declared(&mut fields, "generation=", |value| NonZeroU64::new(decimal(value)?))?,
        refs: declared(&mut fields, "refs_sha256=", binding_digest)?,
        head: declared(&mut fields, "head_sha256=", binding_digest)?,
    };
    fields.next().is_none().then_some(binding)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Agreement {
    Missing,
    Mismatch,
    Match,
}

impl Agreement {
    fn compare<T: Eq>(left: Option<T>, right: Option<T>) -> Self {
        match left.zip(right) {
            None => Self::Missing,
            Some((left, right)) if left == right => Self::Match,
            Some(_) => Self::Mismatch,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Mismatch => "mismatch",
            Self::Match => "match",
        }
    }

    fn status(self) -> u8 {
        match self {
            Self::Match => 0,
            Self::Mismatch => 1,
            Self::Missing => 2,
        }
    }
}

/// Compares bounded caller declarations. A match carries no repository authority.
pub fn verify_capture_binding(input: &str) -> Result<(String, u8), &'static str> {
    if input.len() > MAX_TRANSCRIPT_BYTES {
        return Err("input-too-large");
    }
    let mut lines = input.lines();
    let mut captures = [CaptureBinding::default(), CaptureBinding::default()];
    for capture in &mut captures {
        if let Some(line) = lines.next() {
            *capture = parse_capture_binding(line).ok_or("invalid-capture-binding")?;
        }
    }
    if lines.next().is_some() {
        return Err("expected-at-most-two-capture-bindings");
    }

    let [left, right] = captures;
    let checks = [
        Agreement::compare(left.repository, right.repository),
        Agreement::compare(left.format, right.format),
        Agreement::compare(left.generation, right.generation),
        Agreement::compare(left.refs, right.refs),
        Agreement::compare(left.head, right.head),
    ];
    let result = if checks.contains(&Agreement::Mismatch) {
        Agreement::Mismatch
    } else if checks.contains(&Agreement::Missing) {
        Agreement::Missing
    } else {
        Agreement::Match
    };
    let [repository, format, generation, refs, head] = checks.map(Agreement::label);
    Ok((
        format!(
            "capture_binding={} repository_check={repository} format_check={format} \
             generation_check={generation} refs_check={refs} head_check={head} \
             input=declared association=unchecked backing=unverified admission=not-assessed durability=unknown",
            result.label(),
        ),
        result.status(),
    ))
}

/// Cross-check the counts and declared digests of one caller-supplied transition.
pub fn summarize_inventory_bindings(input: &str) -> Result<(String, u8), &'static str> {
    if input.len() > MAX_TRANSCRIPT_BYTES {
        return Err("input-too-large");
    }
    let mut lines = input.lines();
    let [Some(counts), Some(previous), Some(candidate), None] =
        [lines.next(), lines.next(), lines.next(), lines.next()]
    else {
        return Err("expected-counts-and-two-bindings");
    };
    let mut fields = counts.split(' ');
    if fields.next() != Some("mirror-ref-counts-v1") {
        return Err("expected-counts-and-two-bindings");
    }
    let Some(Capture::Reported(counts)) = parse_inventory(fields) else {
        return Err("expected-successful-counts");
    };
    let previous = parse_capture_binding(previous).ok_or("invalid-capture-binding")?;
    let candidate = parse_capture_binding(candidate).ok_or("invalid-capture-binding")?;
    if previous.format != Some(counts.format) || candidate.format != Some(counts.format)
        || previous.generation != Some(counts.previous) || candidate.generation != Some(counts.candidate)
    {
        return Err("conflicting-transition");
    }

    let repository = Agreement::compare(previous.repository, candidate.repository);
    let refs = Agreement::compare(previous.refs, candidate.refs);
    let head = Agreement::compare(previous.head, candidate.head);
    let disagrees_with_counts = |digest, change| matches!(
        (digest, change),
        (Agreement::Match, Change::Changed) | (Agreement::Mismatch, Change::Unchanged)
    );
    let (result, status) = if repository == Agreement::Mismatch
        || disagrees_with_counts(refs, counts.refs) || disagrees_with_counts(head, counts.head)
    {
        ("conflict", 1)
    } else if [repository, refs, head].contains(&Agreement::Missing) {
        ("incomplete", 2)
    } else {
        ("consistent", 0)
    };
    Ok((format!(
        "inventory-comparison-v1 result={result} format={} previous={} candidate={} \
         added={} moved={} removed={} unchanged={} head={} repository_check={} refs_digest={} head_digest={} \
         input=declared association=unchecked object=unchecked backing=unverified admission=not-assessed",
        counts.format.label(), counts.previous, counts.candidate,
        counts.added, counts.moved, counts.removed, counts.unchanged, counts.head.label(),
        repository.label(), refs.label(), head.label(),
    ), status))
}

fn valid_preview_changes(changed: &str) -> bool {
    let mut allowed = [
        "expected_active_generation", "proposed_generation", "inventory_side", "format", "refs",
        "head", "pack_bytes", "decoded_bytes", "objects", "largest_object", "decoder_work_upper",
        "static_index_expanded_upper", "scratch_bytes", "scratch_file_slots",
    ]
    .into_iter();
    changed.split(',').all(|key| allowed.any(|known| key == known))
}

impl fmt::Display for SummaryV1 {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "mirror-readout-summary-v1 ")?;
        match self.status {
            None => write!(out, "pointer=unknown pointer_generation=unknown pointer_format=unknown")?,
            Some(Status { format, generation: None }) => {
                write!(out, "pointer=empty pointer_generation=none pointer_format={}", format.label())?;
            }
            Some(Status { format, generation: Some(generation) }) => {
                write!(out, "pointer=selected pointer_generation={generation} pointer_format={}", format.label())?;
            }
        }
        write!(out, " inventory_input={}", self.inventory.input_label())?;
        match self.inventory.reported() {
            Some(inventory) => write!(
                out,
                " inventory_refs={} inventory_head={} inventory_format={} \
                 previous_generation={} candidate_generation={} previous_refs={} candidate_refs={}",
                inventory.refs.label(), inventory.head.label(), inventory.format.label(),
                inventory.previous, inventory.candidate, inventory.previous_refs, inventory.candidate_refs,
            )?,
            None => write!(
                out,
                " inventory_refs=unknown inventory_head=unknown inventory_format=unknown \
                 previous_generation=unknown candidate_generation=unknown previous_refs=unknown candidate_refs=unknown",
            )?,
        }
        write!(
            out,
            " preview_input={} preview={} association=unchecked object=unchecked \
             backing=unverified admission=not-assessed",
            self.preview.input_label(),
            self.preview.reported().map_or("unknown", Change::label),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "repository=fixture/project object_format=sha256 generation=none";
    const COUNTS: &str = "mirror-ref-counts-v1 result=ok format=sha256 previous=2 candidate=5 previous_refs=2 candidate_refs=2 added=0 moved=0 removed=0 unchanged=2 head_changed=true input=unverified";
    const PREVIEW: &str = "mirror-intake-preview-compare-v1 result=equal input=declared selection=unchecked object=unchecked backing=unverified admission=not-assessed changed=none";

    #[test]
    fn preserves_empty_pointer_and_independent_changes() {
        let summary = SummaryV1::parse(&format!("{PREVIEW}\r\n{EMPTY}\r\n{COUNTS}\r\n")).unwrap();
        assert_eq!(summary.status.unwrap().generation, None);
        let inventory = summary.inventory.reported().unwrap();
        assert_eq!(inventory.refs, Change::Unchanged);
        assert_eq!(inventory.head, Change::Changed);
        assert_eq!(summary.preview, Capture::Reported(Change::Unchanged));
        assert!(summary.to_string().contains("association=unchecked"));
        assert!(!summary.to_string().contains("fixture/project"));
    }

    #[test]
    fn separates_missing_and_unavailable_captures() {
        let summary = SummaryV1::parse(
            "mirror-ref-counts-v1 result=invalid-candidate input=unverified\n\
             mirror-intake-preview-compare-v1 result=usage input=declared selection=unchecked \
             object=unchecked backing=unverified admission=not-assessed\n",
        )
        .unwrap();
        assert_eq!(summary.status, None);
        assert_eq!(summary.inventory, Capture::Unavailable);
        assert_eq!(summary.preview, Capture::Unavailable);
        assert_eq!(SummaryV1::parse("").unwrap().inventory, Capture::Missing);
    }

    #[test]
    fn reads_selected_pointer_and_changed_declarations() {
        let status = "repository=fixture/project object_format=sha1 generation=9\n";
        let preview = PREVIEW.replace("result=equal", "result=different")
            .replace("changed=none", "changed=head,scratch_bytes");
        let counts = COUNTS.replace(" moved=0 ", " moved=1 ").replace("unchanged=2", "unchanged=1");
        let summary = SummaryV1::parse(&format!("{status}{counts}\n{preview}")).unwrap();
        assert_eq!(summary.status.unwrap().generation.unwrap().get(), 9);
        assert_eq!(summary.inventory.reported().unwrap().refs, Change::Changed);
        assert_eq!(summary.preview, Capture::Reported(Change::Changed));
    }

    #[test]
    fn rejects_ambiguous_captures_and_out_of_bounds_input() {
        assert_eq!(SummaryV1::parse(&format!("{EMPTY}\n{EMPTY}\n")), Err(ParseError::Duplicate));
        assert_eq!(SummaryV1::parse(&" ".repeat(MAX_TRANSCRIPT_BYTES + 1)), Err(ParseError::TooLarge));
        assert_eq!(
            SummaryV1::parse(&COUNTS.replace("candidate_refs=2", "candidate_refs=0")),
            Err(ParseError::InvalidInventory),
        );
        assert_eq!(
            SummaryV1::parse(&COUNTS.replace("candidate_refs=2", "candidate_refs=3")),
            Err(ParseError::InvalidInventory),
        );
        assert_eq!(
            SummaryV1::parse(&PREVIEW.replace("changed=none", "changed=head")),
            Err(ParseError::InvalidPreview),
        );
        assert_eq!(
            SummaryV1::parse(&COUNTS.replace("mirror-ref-counts-v1", "mirror-ref-counts-v2")),
            Err(ParseError::UnknownRecord),
        );
    }
}
