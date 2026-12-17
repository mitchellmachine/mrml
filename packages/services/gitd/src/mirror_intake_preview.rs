//! Argument-only preview shared by the hosted and standalone intake callers.

use std::ffi::OsString;
use std::fmt;

use mrml_git::FullRefName;
use mrml_git_core::ObjectId;

#[path = "mirror_intake_arguments.rs"]
mod mirror_intake_arguments;
#[path = "mirror_intake_assessment.rs"]
pub mod mirror_intake_assessment;

use super::mirror_head_inventory::{DeclaredHead, inspect_declared_head};
use mirror_intake_arguments::{DeclaredTransition, parse, parse_active_generation, scratch_margins};
use mirror_intake_assessment::{Assessment, Bound, Declared, Outcome, assess};

#[derive(Clone, Copy)]
enum InventorySide {
    Active,
    Candidate,
}

impl InventorySide {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "candidate" => Some(Self::Candidate),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Candidate => "candidate",
        }
    }
}

/// A projection of declarations suitable for an operator log.
struct IntakePreview {
    transition: DeclaredTransition,
    side: InventorySide,
    inventory_generation: u64,
    head: DeclaredHead,
    declared: Declared,
    capacity: Assessment,
}

impl IntakePreview {
    fn capacity_result(&self) -> &'static str {
        match self.capacity.outcome {
            Outcome::Fit(_) => "within-logical-limits",
            Outcome::Over(..) => "over-limit",
            Outcome::Indeterminate => "indeterminate",
        }
    }
}

impl fmt::Display for IntakePreview {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (declared_bytes, declared_slots) = match self.declared.scratch_capacity {
            Some((bytes, slots)) => (Bound::Upper(bytes), Bound::Upper(slots)),
            None => (Bound::Unknown, Bound::Unknown),
        };
        let expected = self.transition.expected_active.map_or_else(|| "none".to_owned(), |n| n.to_string());
        let capacity_result = self.capacity_result();
        write!(
            out,
            "mirror-intake-preview-v1 result=preview input=declared selection=unchecked \
             object=unchecked backing=unverified admission=not-assessed format={} \
             expected_active_generation={expected} \
             proposed_generation={} inventory_side={} inventory_generation={} {} \
             capacity_result={capacity_result} scratch_bytes={} scratch_file_slots={} \
             declared_scratch_bytes={declared_bytes} declared_scratch_slots={declared_slots}",
            self.declared.format.name(), self.transition.proposed, self.side.name(),
            self.inventory_generation, self.head.fields(), self.capacity.scratch_bytes, self.declared.objects,
        )?;
        if let Outcome::Over(budget, required, limit) = self.capacity.outcome {
            write!(out, " exceeded={budget} required={required} limit={limit}")?;
        }
        out.write_str(&scratch_margins(
            " ", self.capacity.scratch_bytes, self.declared.objects, self.declared.scratch_capacity,
        ))
    }
}

fn parse_preview(args: &[String]) -> Option<IntakePreview> {
    let ([expected, proposed, side, refs, head], budgets) = args.split_first_chunk::<5>()?;
    let transition = DeclaredTransition::parse(expected, proposed)?;
    let side = InventorySide::parse(side)?;
    let inventory_generation = match side {
        InventorySide::Active => transition.expected_active?,
        InventorySide::Candidate => transition.proposed,
    };
    let declared = parse(budgets)?;
    let capacity = assess(&declared)?;
    let head = inspect_declared_head(
        declared.format, refs, (head != "none").then_some(head.as_str()),
    ).ok()?;
    Some(IntakePreview { transition, side, inventory_generation, head, declared, capacity })
}

const HELP: &str = concat!(
    "usage: mrml-gitd mirror-intake-preview EXPECTED_ACTIVE PROPOSED active|candidate REFS HEAD \\\n",
    "  FORMAT PACK_BYTES DECODED_BYTES OBJECTS LARGEST_OBJECT DECODER_WORK_UPPER \\\n",
    "  STATIC_INDEX_EXPANDED_UPPER [SCRATCH_BYTES SCRATCH_FILE_SLOTS]\n",
    "Preview caller-declared HEAD and logical scratch capacity from inline arguments.\n",
    "The preview opens no config or mirror. It reports admission=not-assessed.\n",
    "See mrml-gitd-mirror-intake-preview(1) for input syntax and result fields.",
);

const COMPARISON_HELP: &str = concat!(
    "usage: mrml-gitd mirror-intake-preview --compare-v1 BASELINE... -- PROPOSED...\n",
    "Each side takes the same inline operands as mirror-intake-preview.\n",
    "Compare declarations only. Exit 0 for equal, 1 for different, 64 for usage.\n",
    "The record lists changed fields and reports admission=not-assessed.",
);

const COMPARISON_RECORD: &str = "mirror-intake-preview-compare-v1";

fn compare_previews(args: &[String]) -> Option<(String, u8)> {
    let mut sides = args.split(|arg| arg == "--");
    let baseline_args = sides.next()?;
    let proposed_args = sides.next()?;
    if sides.next().is_some() {
        return None;
    }

    let baseline = parse_preview(baseline_args)?;
    let proposed = parse_preview(proposed_args)?;
    // Both inputs have passed the canonical inventory and HEAD parsers.
    // Compare the symbolic declaration separately from changes in its ref row.
    fn symbolic_spelling(head: &str) -> &str {
        head.strip_prefix("ref: ").unwrap_or(head)
    }
    let baseline_head = baseline_args[4].as_str();
    let proposed_head = proposed_args[4].as_str();
    let baseline_declared = &baseline.declared;
    let proposed_declared = &proposed.declared;
    let (baseline_bytes, baseline_slots) = baseline_declared.scratch_capacity.unzip();
    let (proposed_bytes, proposed_slots) = proposed_declared.scratch_capacity.unzip();
    let changes = [
        ("expected_active_generation", baseline.transition.expected_active != proposed.transition.expected_active),
        ("proposed_generation", baseline.transition.proposed != proposed.transition.proposed),
        ("inventory_side", baseline.side.name() != proposed.side.name()),
        ("format", baseline_declared.format != proposed_declared.format),
        ("refs", baseline_args[3] != proposed_args[3]),
        ("head", symbolic_spelling(baseline_head) != symbolic_spelling(proposed_head)),
        ("pack_bytes", baseline_declared.pack != proposed_declared.pack),
        ("decoded_bytes", baseline_declared.decoded != proposed_declared.decoded),
        ("objects", baseline_declared.objects != proposed_declared.objects),
        ("largest_object", baseline_declared.largest != proposed_declared.largest),
        ("decoder_work_upper", baseline_declared.decoder != proposed_declared.decoder),
        ("static_index_expanded_upper", baseline_declared.index != proposed_declared.index),
        ("scratch_bytes", baseline_bytes != proposed_bytes),
        ("scratch_file_slots", baseline_slots != proposed_slots),
    ];
    let changed = changes.into_iter().filter_map(|(field, differs)| differs.then_some(field))
        .collect::<Vec<_>>();
    let (result, fields, status) = if changed.is_empty() {
        ("equal", "none".to_owned(), 0)
    } else {
        ("different", changed.join(","), 1)
    };
    Some((
        format!(
            "{COMPARISON_RECORD} result={result} input=declared selection=unchecked \
             object=unchecked backing=unverified admission=not-assessed changed={fields}"
        ),
        status,
    ))
}

fn render_comparison(args: impl Iterator<Item = OsString>) -> (String, u8) {
    // The largest valid request has 14 arguments per side plus the separator.
    // Take one extra operand so a valid prefix followed by junk is rejected.
    let args = args.take(30).map(|arg| arg.into_string().ok()).collect::<Option<Vec<_>>>();
    if let Some([option]) = args.as_deref()
        && option == "--help"
    {
        return (COMPARISON_HELP.to_owned(), 0);
    }
    args.as_deref().and_then(compare_previews).unwrap_or_else(|| (
        format!(
            "{COMPARISON_RECORD} result=usage input=declared selection=unchecked \
             object=unchecked backing=unverified admission=not-assessed"
        ),
        64,
    ))
}

const EXPECT_HEAD_RECORD: &str = "mirror-intake-preview-expect-head-v1";
const DECLARED_SCOPE: &str =
    "input=declared selection=unchecked object=unchecked backing=unverified admission=not-assessed";
const EXPECT_HEAD_HELP: &str = concat!(
    "usage: mrml-gitd mirror-intake-preview --expect-head-v1 EXPECTED_REF EXPECTED_TIP PREVIEW_OPERANDS...\n",
    "Require the declared symbolic HEAD to name the expected branch and its exact ref row tip.\n",
    "Exit 0 for agreement, 1 for disagreement or an unresolved symbolic row, 64 for usage.",
);

fn expect_preview_head(args: &[String]) -> Option<(String, u8)> {
    let ([expected_ref, expected_tip], preview_args) = args.split_first_chunk::<2>()?;
    let preview = parse_preview(preview_args)?;
    let expected_ref = FullRefName::parse(expected_ref).ok()?;
    if !expected_ref.as_str().starts_with("refs/heads/") {
        return None;
    }
    let tip = ObjectId::parse_for(preview.declared.format, expected_tip)?;
    if tip.is_zero() || tip.to_hex().as_str() != expected_tip {
        return None;
    }
    let (result, reason, status) = match &preview.head {
        DeclaredHead::Symbolic { branch, .. } if branch != &expected_ref => {
            ("mismatch", "different-head-ref", 1)
        }
        DeclaredHead::Symbolic { tip: actual, .. } if *actual != tip => {
            ("mismatch", "different-head-tip", 1)
        }
        DeclaredHead::Symbolic { .. } => ("match", "expected-ref-and-tip", 0),
        DeclaredHead::SymbolicWithoutRef { .. } => ("unresolved", "missing-ref-row", 1),
        DeclaredHead::Detached { .. } => ("unresolved", "detached-head", 1),
        DeclaredHead::Absent => ("unresolved", "absent-head", 1),
    };
    Some((
        format!(
            "{EXPECT_HEAD_RECORD} result={result} reason={reason} {DECLARED_SCOPE} \
             format={} capacity_result={} scratch_bytes={} scratch_file_slots={}",
            preview.declared.format.name(),
            preview.capacity_result(),
            preview.capacity.scratch_bytes,
            preview.declared.objects,
        ),
        status,
    ))
}

fn render_head_expectation(args: impl Iterator<Item = OsString>) -> (String, u8) {
    // Two expectation operands, at most 14 preview operands, and one excess operand.
    let args = args.take(17).map(|arg| arg.into_string().ok()).collect::<Option<Vec<_>>>();
    if let Some([option]) = args.as_deref()
        && option == "--help"
    {
        return (EXPECT_HEAD_HELP.to_owned(), 0);
    }
    args.as_deref().and_then(expect_preview_head).unwrap_or_else(|| (
        format!("{EXPECT_HEAD_RECORD} result=usage {DECLARED_SCOPE}"),
        64,
    ))
}

/// Returns the preview record and status for inline command operands.
pub fn render(args: impl IntoIterator<Item = OsString>) -> (String, u8) {
    let mut args = args.into_iter().peekable();
    if args.next_if(|arg| arg == "--expect-head-v1").is_some() {
        return render_head_expectation(args);
    }
    if args.next_if(|arg| arg == "--compare-v1").is_some() {
        return render_comparison(args);
    }
    if args.next_if(|arg| arg == "--explain-scratch-v1").is_some() {
        return render_scratch_explanation(args);
    }
    if args.next_if(|arg| arg == "--check-plan-v1").is_some() {
        return render_plan_check(args);
    }
    let args = args.take(15).map(|arg| arg.into_string().ok()).collect::<Option<Vec<_>>>();
    if let Some([option]) = args.as_deref()
        && option == "--help"
    {
        return (HELP.to_owned(), 0);
    }
    if let Some(preview) = args.as_deref().and_then(parse_preview) {
        return (preview.to_string(), 0);
    }
    (
        "mirror-intake-preview-v1 result=usage input=declared selection=unchecked \
         backing=unverified admission=not-assessed".to_owned(),
        64,
    )
}

const SCRATCH_REPORT: &str = "mirror-intake-preview-scratch-v1";
const SCRATCH_HELP: &str = concat!(
    "usage: mrml-gitd mirror-intake-preview --explain-scratch-v1 PREVIEW_OPERANDS...\n",
    "Explain the calculated scratch bytes and file slots against caller-declared limits.\n",
    "The record reports each margin independently. Omitted limits stay unknown.",
);

fn render_scratch_explanation(args: impl Iterator<Item = OsString>) -> (String, u8) {
    let args = args.take(15).map(|arg| arg.into_string().ok()).collect::<Option<Vec<_>>>();
    if let Some([option]) = args.as_deref()
        && option == "--help"
    {
        return (SCRATCH_HELP.to_owned(), 0);
    }
    let Some(preview) = args.as_deref().and_then(parse_preview) else {
        return (format!("{SCRATCH_REPORT} result=usage {DECLARED_SCOPE}"), 64);
    };
    let (limit_bytes, limit_slots) = match preview.declared.scratch_capacity {
        Some((bytes, slots)) => (Bound::Upper(bytes), Bound::Upper(slots)),
        None => (Bound::Unknown, Bound::Unknown),
    };
    let decoded = preview.declared.decoded;
    let slots = preview.declared.objects;
    let required_bytes = preview.capacity.scratch_bytes;
    let margins = scratch_margins(" ", required_bytes, slots, preview.declared.scratch_capacity);
    (
        format!(
            "{SCRATCH_REPORT} result=explained {DECLARED_SCOPE} \
             requirement_source=calculated-from-declarations limit_source=caller-declaration \
             decoded_bytes={decoded} type_bytes={slots} required_scratch_bytes={required_bytes} \
             declared_scratch_bytes={limit_bytes} required_scratch_slots={slots} \
             declared_scratch_slots={limit_slots}{margins}"
        ),
        0,
    )
}


const PLAN_RECORD: &str = "mirror-intake-preview-plan-v1";
const PLAN_HELP: &str = concat!(
    "usage: mrml-gitd mirror-intake-preview --check-plan-v1 REPORTED_ACTIVE PERMISSION PREVIEW_OPERANDS...\n",
    "REPORTED_ACTIVE is a nonzero generation, none, or unknown. PERMISSION is denied or unknown.\n",
    "Exit 0 for consistent declarations, 1 for a known blocker, 2 for incomplete checks, 64 for usage.\n",
    "The preview checks declarations only. Backing remains unverified and admission stays unassessed.",
);

fn check_preview_plan(args: &[String]) -> Option<(String, u8)> {
    let ([reported, permission], preview_args) = args.split_first_chunk::<2>()?;
    let preview = parse_preview(preview_args)?;
    let (generation_check, stale) = match reported.as_str() {
        "unknown" => ("unknown", false),
        value if parse_active_generation(value)? == preview.transition.expected_active => {
            ("declared-match", false)
        }
        _ => ("stale-plan", true),
    };
    let (permission, denied) = match permission.as_str() {
        "denied" => ("declared-denied", true),
        "unknown" => ("unverified", false),
        _ => return None,
    };
    let capacity_result = match &preview.capacity.outcome {
        Outcome::Fit(_) if preview.declared.scratch_capacity.is_none() => "indeterminate",
        _ => preview.capacity_result(),
    };
    let (result, status) = if denied || stale || capacity_result == "over-limit" {
        ("blocked", 1)
    } else if generation_check == "unknown" || capacity_result == "indeterminate" {
        ("incomplete", 2)
    } else {
        ("consistent", 0)
    };
    let margins = scratch_margins(
        " ", preview.capacity.scratch_bytes, preview.declared.objects, preview.declared.scratch_capacity,
    );
    Some((
        format!(
            "{PLAN_RECORD} result={result} {DECLARED_SCOPE} permission={permission} \
             generation_check={generation_check} capacity_result={capacity_result} \
             required_scratch_bytes={} required_scratch_slots={}{margins}",
            preview.capacity.scratch_bytes, preview.declared.objects,
        ),
        status,
    ))
}

fn render_plan_check(args: impl Iterator<Item = OsString>) -> (String, u8) {
    // Two check operands, at most 14 preview operands, and one excess operand.
    let args = args.take(17).map(|arg| arg.into_string().ok()).collect::<Option<Vec<_>>>();
    if let Some([option]) = args.as_deref()
        && option == "--help"
    {
        return (PLAN_HELP.to_owned(), 0);
    }
    args.as_deref().and_then(check_preview_plan).unwrap_or_else(|| (
        format!("{PLAN_RECORD} result=usage {DECLARED_SCOPE}"),
        64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_declared_active_candidate_and_absent_expectations() {
        let tip = "11".repeat(32);
        let refs = format!("refs/heads/main {tip}\n");
        let prefix = "mirror-intake-preview-v1 result=preview input=declared selection=unchecked \
                      object=unchecked backing=unverified admission=not-assessed format=sha256";
        let make_args = |expected, side, refs, head, capacity: &[&str]| {
            [expected, "5", side, refs, head, "sha256", "80", "40", "2", "30", "200", "unused"]
                .into_iter().chain(capacity.iter().copied()).map(str::to_owned).collect::<Vec<_>>()
        };
        let active = make_args("2", "active", &refs, "refs/heads/main\n", &["43", "2"]);
        assert_eq!(
            parse_preview(&active).unwrap().to_string(),
            format!(
                "{prefix} expected_active_generation=2 proposed_generation=5 inventory_side=active \
                 inventory_generation=2 head_state=symbolic-declared head=refs/heads/main tip={tip} \
                 capacity_result=within-logical-limits scratch_bytes=42 scratch_file_slots=2 \
                 declared_scratch_bytes=43 declared_scratch_slots=2 \
                 scratch_bytes_margin=remaining:1 scratch_slots_margin=remaining:0"
            ),
        );
        let candidate = make_args("2", "candidate", &refs, "refs/heads/next\n", &["41", "2"]);
        assert_eq!(
            parse_preview(&candidate).unwrap().to_string(),
            format!(
                "{prefix} expected_active_generation=2 proposed_generation=5 inventory_side=candidate \
                 inventory_generation=5 head_state=symbolic-no-ref-row head=refs/heads/next \
                 capacity_result=over-limit scratch_bytes=42 scratch_file_slots=2 \
                 declared_scratch_bytes=41 declared_scratch_slots=2 \
                 exceeded=scratch-bytes required=42 limit=41 \
                 scratch_bytes_margin=short:1 scratch_slots_margin=remaining:0"
            ),
        );
        let absent = make_args("none", "candidate", "", "none", &[]);
        assert_eq!(
            parse_preview(&absent).unwrap().to_string(),
            format!(
                "{prefix} expected_active_generation=none proposed_generation=5 inventory_side=candidate \
                 inventory_generation=5 head_state=absent capacity_result=within-logical-limits \
                 scratch_bytes=42 scratch_file_slots=2 declared_scratch_bytes=unknown \
                 declared_scratch_slots=unknown scratch_bytes_margin=unknown scratch_slots_margin=unknown"
            ),
        );
        assert!(parse_preview(&make_args("none", "active", "", "none", &[])).is_none());
    }

    #[test]
    fn refuses_expected_main_in_empty_and_detached_captures() {
        let scope = "input=declared selection=unchecked object=unchecked backing=unverified admission=not-assessed";
        // The tips come from stock Git fixtures that have a topic ref and no main ref.
        for (format, tip, empty_pack, index) in [
            ("sha1", "0578d56f27e4db78c55ceed28450b4ed20b0f616", "32", "100"),
            ("sha256", "af98f84e5da66a0295a04088e3f76578014f978547c972f746606e0b1f37e945", "44", "unused"),
        ] {
            let refs = format!("refs/heads/topic {tip}\n");
            let detached = format!("{tip}\n");
            let unborn = "ref: refs/heads/main\n";
            let run = |refs, head, pack, decoded, objects, largest| {
                render(
                    [
                        "--expect-head-v1", "refs/heads/main", tip, "none", "5",
                        "candidate", refs, head, format, pack, decoded, objects,
                        largest, "200", index, "48", "4",
                    ]
                    .into_iter()
                    .map(OsString::from),
                )
            };

            assert_eq!(
                run("", unborn, empty_pack, "0", "0", "0"),
                (format!("mirror-intake-preview-expect-head-v1 result=usage {scope}"), 64),
            );

            for (refs, head, reason) in [
                ("", unborn, "missing-ref-row"),
                (refs.as_str(), detached.as_str(), "detached-head"),
            ] {
                assert_eq!(
                    run(refs, head, "80", "40", "2", "30"),
                    (
                        format!(
                            "mirror-intake-preview-expect-head-v1 result=unresolved reason={reason} {scope} \
                             format={format} capacity_result=within-logical-limits scratch_bytes=42 scratch_file_slots=2"
                        ),
                        1,
                    ),
                );
            }
        }
    }

    #[test]
    fn checks_declared_plan_outcomes_independently() {
        let run = |expected, reported, permission, decoder, limits: &[&str]| {
            render(
                [
                    "--check-plan-v1", reported, permission, expected, "5", "candidate", "",
                    "none", "sha256", "80", "40", "2", "30", decoder, "unused",
                ]
                .into_iter().chain(limits.iter().copied()).map(OsString::from),
            )
        };
        assert_eq!(
            run("2", "3", "denied", "200", &["41", "1"]),
            (
                format!(
                    "{PLAN_RECORD} result=blocked {DECLARED_SCOPE} permission=declared-denied \
                     generation_check=stale-plan capacity_result=over-limit \
                     required_scratch_bytes=42 required_scratch_slots=2 \
                     scratch_bytes_margin=short:1 scratch_slots_margin=short:1"
                ),
                1,
            ),
        );
        assert_eq!(
            run("none", "none", "unknown", "200", &["42", "2"]),
            (
                format!(
                    "{PLAN_RECORD} result=consistent {DECLARED_SCOPE} permission=unverified \
                     generation_check=declared-match capacity_result=within-logical-limits \
                     required_scratch_bytes=42 required_scratch_slots=2 \
                     scratch_bytes_margin=remaining:0 scratch_slots_margin=remaining:0"
                ),
                0,
            ),
        );
        assert_eq!(
            run("none", "unknown", "unknown", "200", &[]),
            (
                format!(
                    "{PLAN_RECORD} result=incomplete {DECLARED_SCOPE} permission=unverified \
                     generation_check=unknown capacity_result=indeterminate \
                     required_scratch_bytes=42 required_scratch_slots=2 \
                     scratch_bytes_margin=unknown scratch_slots_margin=unknown"
                ),
                2,
            ),
        );
        assert_eq!(run("2", "2", "unknown", "unknown", &["42", "2"]).1, 2);
        assert_eq!(run("none", "2", "unknown", "200", &["42", "2"]).1, 1);
        assert_eq!(run("2", "02", "unknown", "200", &["42", "2"]).1, 64);
        assert_eq!(run("2", "2", "unknown", "200", &["42", "2", "extra"]).1, 64);
        assert_eq!(
            run("2", "2", "allowed", "200", &["42", "2"]),
            (format!("{PLAN_RECORD} result=usage {DECLARED_SCOPE}"), 64),
        );
    }

    #[test]
    fn spare_declared_capacity_does_not_override_a_denial() {
        for (permission, result, decision, status) in [
            ("unknown", "consistent", "unverified", 0),
            ("denied", "blocked", "declared-denied", 1),
        ] {
            let args = [
                "--check-plan-v1", "2", permission, "2", "5", "candidate", "", "none",
                "sha256", "80", "40", "2", "30", "200", "unused", "48", "4",
            ];
            assert_eq!(
                render(args.into_iter().map(OsString::from)),
                (
                    format!(
                        "mirror-intake-preview-plan-v1 result={result} input=declared selection=unchecked \
                         object=unchecked backing=unverified admission=not-assessed permission={decision} \
                         generation_check=declared-match capacity_result=within-logical-limits \
                         required_scratch_bytes=42 required_scratch_slots=2 \
                         scratch_bytes_margin=remaining:6 scratch_slots_margin=remaining:2"
                    ),
                    status,
                ),
            );
        }
    }

    #[test]
    fn compares_declarations_without_echoing_inputs() {
        for (format, id_len, index) in [("sha1", 40, "100"), ("sha256", 64, "unused")] {
            let original = format!("refs/heads/main {}\n", "1".repeat(id_len));
            let updated = format!("refs/heads/main {}\n", "2".repeat(id_len));
            let baseline = [
                "2", "5", "candidate", &original, "refs/heads/main\n", format,
                "80", "40", "2", "30", "200", index, "43", "2",
            ];
            let run = |other: &[&str], extra: Option<&str>| {
                render(["--compare-v1"].into_iter().chain(baseline).chain(["--"])
                    .chain(other.iter().copied()).chain(extra).map(OsString::from))
            };
            let mut other = baseline;
            other[4] = "ref: refs/heads/main\n";
            let labels = "input=declared selection=unchecked object=unchecked backing=unverified admission=not-assessed";
            assert_eq!(
                run(&other, None),
                (format!("{COMPARISON_RECORD} result=equal {labels} changed=none"), 0),
            );
            other[3] = &updated;
            other[12] = "41";
            assert_eq!(
                run(&other, None),
                (format!("{COMPARISON_RECORD} result=different {labels} changed=refs,scratch_bytes"), 1),
            );
            other[4] = "none";
            assert_eq!(
                run(&other[..12], None),
                (format!("{COMPARISON_RECORD} result=different {labels} changed=refs,head,scratch_bytes,scratch_file_slots"), 1),
            );
            other[12] = "0";
            other[13] = "0";
            assert_eq!(
                run(&other, None).0.rsplit_once(" changed=").unwrap().1,
                "refs,head,scratch_bytes,scratch_file_slots",
            );
            assert_eq!(
                run(&other, Some("extra")),
                (format!("{COMPARISON_RECORD} result=usage {labels}"), 64),
            );
        }
    }
}
