//! Portable stdin caller for versioned Gitd readout summaries.

mod mirror_readout_summary;

use std::io::{self, Read};
use std::process::ExitCode;

use mirror_readout_summary::{
    MAX_TRANSCRIPT_BYTES, ParseError, SummaryV1, summarize_inventory_bindings, verify_capture_binding, verify_intake_pair,
};

const HELP: &str = concat!(
    "usage: mirror-readout-summary [--help|--check-intake-pair|--check-capture-binding|--compare-inventory]\n",
    "Read up to 4096 bytes of captured mirror-status, mirror-ref-counts-v1, and ",
    "mirror-intake-preview-compare-v1 records from stdin.\n",
    "Supply at most one record of each kind. Use counts-only inventory records.\n",
    "\nReading an inventory summary:\n",
    "  With inventory_input=reported, inventory_refs=changed means at least one ref was added, moved, or removed.\n",
    "  inventory_refs=unchanged inventory_head=changed means only the symbolic HEAD target changed.\n",
    "  Both fields can be unchanged across a loose-to-packed ref conversion. The report does not inspect layout.\n",
    "  inventory_input=missing means no counts record. Unavailable means a supplied counts record reported failure or usage.\n",
    "  Both leave the ref and HEAD comparison unknown.\n",
    "  association=unchecked object=unchecked backing=unverified admission=not-assessed.\n\n",
    "--check-intake-pair checks the declared format and generations in counts and a candidate preview.\n",
    "Different repositories can report the same values. association=unchecked means repository identity was not checked.\n",
    "--check-capture-binding compares up to two mirror-candidate-binding-v1 declarations from stdin. ",
    "Exit 0 for agreement, 1 for disagreement, 2 for missing evidence, and 64 for invalid input.\n",
    "--compare-inventory expects successful counts, then previous and candidate binding declarations.\n",
    "Exit 0 for consistent declarations, 1 for a conflict, 2 for missing values without a conflict, and 64 for invalid input.",
);

fn read_transcript(input: impl Read) -> Result<String, &'static str> {
    let mut transcript = String::new();
    input.take((MAX_TRANSCRIPT_BYTES + 1) as u64).read_to_string(&mut transcript)
        .map_err(|_| "unreadable-input")?;
    Ok(transcript)
}

fn read_summary(input: impl Read) -> Result<SummaryV1, &'static str> {
    SummaryV1::parse(&read_transcript(input)?).map_err(|error| match error {
        ParseError::TooLarge => "input-too-large",
        ParseError::UnknownRecord => "unknown-record",
        ParseError::Duplicate => "duplicate-record",
        ParseError::InvalidStatus => "invalid-status",
        ParseError::InvalidInventory => "invalid-inventory",
        ParseError::InvalidPreview => "invalid-preview",
    })
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next() {
        None => read_summary(io::stdin().lock()).map(|summary| (summary.to_string(), 0)),
        Some(option) if option == "--help" && args.next().is_none() => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Some(option) if option == "--check-intake-pair" && args.next().is_none() => {
            read_transcript(io::stdin().lock()).and_then(|input| verify_intake_pair(&input))
                .map(|summary| (summary, 0))
        }
        Some(option) if option == "--check-capture-binding" && args.next().is_none() => {
            read_transcript(io::stdin().lock()).and_then(|input| verify_capture_binding(&input))
        }
        Some(option) if option == "--compare-inventory" && args.next().is_none() => {
            read_transcript(io::stdin().lock()).and_then(|input| summarize_inventory_bindings(&input))
        }
        _ => {
            eprintln!("usage: mirror-readout-summary [--help|--check-intake-pair|--check-capture-binding|--compare-inventory]");
            return ExitCode::from(64);
        }
    };
    match result {
        Ok((summary, status)) => {
            println!("{summary}");
            ExitCode::from(status)
        }
        Err(reason) => {
            eprintln!("mirror-readout-summary-v1 error={reason}");
            ExitCode::from(64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_summary_uses_a_distinct_unknown_for_an_unavailable_inventory() {
        let input = b"mirror-ref-counts-v1 result=invalid-candidate input=unverified\n\
                      repository=demo/repo object_format=sha1 generation=none\n";
        assert_eq!(
            read_summary(input.as_slice()).unwrap().to_string(),
            "mirror-readout-summary-v1 pointer=empty pointer_generation=none pointer_format=sha1 \
             inventory_input=unavailable inventory_refs=unknown inventory_head=unknown \
             inventory_format=unknown previous_generation=unknown candidate_generation=unknown \
             previous_refs=unknown candidate_refs=unknown preview_input=missing preview=unknown \
             association=unchecked object=unchecked backing=unverified admission=not-assessed",
        );
    }

    #[test]
    fn reports_same_size_ref_replacement_with_stable_head() {
        let before = b"mirror-ref-counts-v1 result=ok format=sha256 previous=2 candidate=5 \
                       previous_refs=2 candidate_refs=2 added=0 moved=0 removed=0 unchanged=2 \
                       head_changed=false input=unverified\n";
        let after = b"mirror-ref-counts-v1 result=ok format=sha256 previous=2 candidate=5 \
                      previous_refs=2 candidate_refs=2 added=1 moved=0 removed=1 unchanged=1 \
                      head_changed=false input=unverified\n";

        for (capture, expected_refs) in [(before, "unchanged"), (after, "changed")] {
            assert_eq!(
                read_summary(capture.as_slice()).unwrap().to_string(),
                format!(
                    "mirror-readout-summary-v1 pointer=unknown pointer_generation=unknown \
                     pointer_format=unknown inventory_input=reported inventory_refs={expected_refs} \
                     inventory_head=unchanged inventory_format=sha256 previous_generation=2 \
                     candidate_generation=5 previous_refs=2 candidate_refs=2 preview_input=missing \
                     preview=unknown association=unchecked object=unchecked backing=unverified \
                     admission=not-assessed"
                ),
            );
        }
    }

    #[test]
    fn verifies_only_consistent_candidate_declarations() {
        let counts = "mirror-ref-counts-v1 result=ok format=sha256 previous=2 candidate=5 \
                      previous_refs=1 candidate_refs=1 added=0 moved=1 removed=0 unchanged=0 \
                      head_changed=false input=unverified";
        let preview = format!(
            "mirror-intake-preview-v1 result=preview input=declared selection=unchecked object=unchecked \
             backing=unverified admission=not-assessed format=sha256 expected_active_generation=2 \
             proposed_generation=5 inventory_side=candidate inventory_generation=5 \
             head_state=symbolic-declared head=refs/heads/main tip={} capacity_result=within-logical-limits \
             scratch_bytes=42 scratch_file_slots=2 declared_scratch_bytes=48 declared_scratch_slots=4 \
             scratch_bytes_margin=remaining:6 scratch_slots_margin=remaining:2",
            "11".repeat(32)
        );
        let run = |preview: &str| verify_intake_pair(&format!("{counts}\n{preview}\n"));
        assert_eq!(
            run(&preview).unwrap(),
            "inventory_refs=changed inventory_head=unchanged inventory_format=sha256 \
             previous_generation=2 candidate_generation=5 capacity_result=within-logical-limits \
             scratch_bytes_margin=remaining:6 scratch_slots_margin=remaining:2 \
             association=unchecked object=unchecked backing=unverified admission=not-assessed",
        );
        assert_eq!(
            run(&preview.replace("expected_active_generation=2", "expected_active_generation=3")),
            Err("conflicting-transition"),
        );
        let other_format = preview.replace("format=sha256", "format=sha1")
            .replace(&"11".repeat(32), &"11".repeat(20));
        assert_eq!(run(&other_format), Err("conflicting-transition"));
        for invalid in [
            preview.replace("inventory_side=candidate", "inventory_side=active"),
            preview.replace("inventory_generation=5", "inventory_generation=4"),
            preview.replace("remaining:6", "remaining:7"),
            preview.replace("backing=unverified", "backing=verified"),
        ] {
            assert_eq!(run(&invalid), Err("invalid-candidate-preview"));
        }
        let unknown = preview.replace("declared_scratch_bytes=48", "declared_scratch_bytes=unknown")
            .replace("declared_scratch_slots=4", "declared_scratch_slots=unknown")
            .replace("remaining:6", "unknown").replace("remaining:2", "unknown");
        assert!(run(&unknown).unwrap().contains("scratch_bytes_margin=unknown scratch_slots_margin=unknown"));
        let short = preview.replace("within-logical-limits", "over-limit")
            .replace("declared_scratch_bytes=48", "declared_scratch_bytes=41")
            .replace("scratch_bytes_margin=remaining:6", "exceeded=scratch-bytes required=42 limit=41 scratch_bytes_margin=short:1");
        assert!(run(&short).unwrap().contains("capacity_result=over-limit scratch_bytes_margin=short:1"));
        assert_eq!(verify_intake_pair(counts), Err("expected-counts-and-preview"));
    }

    #[test]
    fn capture_binding_distinguishes_incomplete_conflicting_and_matching_declarations() {
        const ORIGINAL: &str = "mirror-candidate-binding-v1 repository=fixture/project object_format=sha1 \
                                generation=7 refs_sha256=b4e8d9f0d6c86fd8ba251313b09c58d0669ec7333cae7b711d59975fcde97a6d \
                                head_sha256=599bbcd7b7f94b50d9b83318ba0dd4b8e1ba9e39d1d3ee73d1fbbd70496d0f93";
        const SCOPE: &str = "input=declared association=unchecked backing=unverified admission=not-assessed durability=unknown";
        let compare = |other: &str| verify_capture_binding(&format!("{ORIGINAL}\n{other}\n")).unwrap();
        assert_eq!(
            compare(ORIGINAL),
            (format!("capture_binding=match repository_check=match format_check=match generation_check=match refs_check=match head_check=match {SCOPE}"), 0),
        );
        assert_eq!(
            compare(&ORIGINAL.replace("repository=fixture/project", "repository=unknown")),
            (format!("capture_binding=missing repository_check=missing format_check=match generation_check=match refs_check=match head_check=match {SCOPE}"), 2),
        );
        let mixed = ORIGINAL.replace("repository=fixture/project", "repository=fixture/other")
            .replace("generation=7", "generation=unknown");
        assert_eq!(
            compare(&mixed),
            (format!("capture_binding=mismatch repository_check=mismatch format_check=match generation_check=missing refs_check=match head_check=match {SCOPE}"), 1),
        );
        assert_eq!(verify_capture_binding(ORIGINAL).unwrap().1, 2);
        let invalid = ORIGINAL.replace("generation=7", "generation=07");
        assert_eq!(
            verify_capture_binding(&format!("{ORIGINAL}\n{invalid}\n")),
            Err("invalid-capture-binding"),
        );
    }

    // Digests from the existing stock-derived capture fixture's unchanged refs and HEAD.
    const CAPTURE_REFS: [(&str, &str); 2] = [
        ("sha1", "0f2291e266e43ed894fe0a3d7060082cc99a0c9d39ca2826c97905e134d11fcc"),
        ("sha256", "c7a1e0138071cbb37157adbc27e5126f0b804f545dd40485f6663147387eff48"),
    ];
    const CAPTURE_HEAD: &str = "599bbcd7b7f94b50d9b83318ba0dd4b8e1ba9e39d1d3ee73d1fbbd70496d0f93";
    const CAPTURE_SCOPE: &str =
        "input=declared association=unchecked backing=unverified admission=not-assessed durability=unknown";

    fn generation_capture(format: &str, refs: &str, generation: &str) -> String {
        format!(
            "mirror-candidate-binding-v1 repository=owner/fixture object_format={format} \
             generation={generation} refs_sha256={refs} head_sha256={CAPTURE_HEAD}"
        )
    }

    #[test]
    fn rejects_other_rollback_repository_with_identical_selection_evidence() {
        for (format, refs) in CAPTURE_REFS {
            let expected = generation_capture(format, refs, "7");
            let other = expected.replacen("repository=owner/fixture", "repository=owner/other", 1);
            assert_eq!(
                verify_capture_binding(&format!("{expected}\n{expected}\n")).unwrap(),
                (
                    format!(
                        "capture_binding=match repository_check=match format_check=match \
                         generation_check=match refs_check=match head_check=match {CAPTURE_SCOPE}"
                    ),
                    0,
                ),
            );
            assert_eq!(
                verify_capture_binding(&format!("{expected}\n{other}\n")).unwrap(),
                (
                    format!(
                        "capture_binding=mismatch repository_check=mismatch format_check=match \
                         generation_check=match refs_check=match head_check=match {CAPTURE_SCOPE}"
                    ),
                    1,
                ),
            );
        }
    }

    #[test]
    fn rejects_stale_capture_generation_with_identical_refs_and_head() {
        for (format, refs) in CAPTURE_REFS {
            let current = generation_capture(format, refs, "7");
            let stale = generation_capture(format, refs, "6");
            let last_good = format!("{current}\n{current}\n");
            let good_result = (
                format!(
                    "capture_binding=match repository_check=match format_check=match generation_check=match \
                     refs_check=match head_check=match {CAPTURE_SCOPE}"
                ),
                0,
            );
            assert_eq!(verify_capture_binding(&last_good).unwrap(), good_result);
            assert_eq!(
                verify_capture_binding(&format!("{current}\n{stale}\n")).unwrap(),
                (
                    format!(
                        "capture_binding=mismatch repository_check=match format_check=match generation_check=mismatch \
                         refs_check=match head_check=match {CAPTURE_SCOPE}"
                    ),
                    1,
                ),
            );
            assert_eq!(verify_capture_binding(&last_good).unwrap(), good_result);
        }
    }

    #[test]
    fn reports_missing_capture_generation_with_identical_refs_and_head() {
        for (format, refs) in CAPTURE_REFS {
            let current = generation_capture(format, refs, "7");
            let unknown = generation_capture(format, refs, "unknown");
            assert_eq!(
                verify_capture_binding(&format!("{current}\n{unknown}\n")).unwrap(),
                (
                    format!(
                        "capture_binding=missing repository_check=match format_check=match generation_check=missing \
                         refs_check=match head_check=match {CAPTURE_SCOPE}"
                    ),
                    2,
                ),
            );
        }
    }

    #[test]
    fn compares_counts_and_declared_digests_for_stock_transitions() {
        let main = "599bbcd7b7f94b50d9b83318ba0dd4b8e1ba9e39d1d3ee73d1fbbd70496d0f93";
        let early = "c084fac36a0afc225b01d5f4576989cb3a6a102b6b1655fb1facc1b7731b3459";
        let scope = "input=declared association=unchecked object=unchecked backing=unverified admission=not-assessed";
        for (format, before, after) in [
            (
                "sha1",
                "36dc627cf53b674145248f2eb376972f59ff773e244292e74e7839f261a97868",
                "0f2291e266e43ed894fe0a3d7060082cc99a0c9d39ca2826c97905e134d11fcc",
            ),
            (
                "sha256",
                "b235655422e937f1fe62b4d7ca7e9193eadeca045c56108a34f378939efab8b7",
                "c7a1e0138071cbb37157adbc27e5126f0b804f545dd40485f6663147387eff48",
            ),
        ] {
            let binding = |generation, refs, head| format!(
                "mirror-candidate-binding-v1 repository=owner/fixture object_format={format} \
                 generation={generation} refs_sha256={refs} head_sha256={head}"
            );
            let previous = binding("7", before, main);
            let run = |counts: &str, candidate: &str| {
                summarize_inventory_bindings(&format!(
                    "mirror-ref-counts-v1 result=ok format={format} previous=7 candidate=9 \
                     {counts} input=unverified\n{previous}\n{candidate}\n"
                ))
            };
            let unchanged = "previous_refs=3 candidate_refs=3 added=0 moved=0 removed=0 unchanged=3 head_changed=false";
            let changed = "previous_refs=3 candidate_refs=4 added=2 moved=1 removed=1 unchanged=1 head_changed=true";
            let current = binding("9", before, main);
            assert_eq!(run(unchanged, &current), Ok((format!(
                "inventory-comparison-v1 result=consistent format={format} previous=7 candidate=9 added=0 moved=0 \
                 removed=0 unchanged=3 head=unchanged repository_check=match refs_digest=match head_digest=match {scope}"
            ), 0)));
            assert_eq!(run(changed, &binding("9", after, early)), Ok((format!(
                "inventory-comparison-v1 result=consistent format={format} previous=7 candidate=9 added=2 moved=1 \
                 removed=1 unchanged=1 head=changed repository_check=match refs_digest=mismatch head_digest=mismatch {scope}"
            ), 0)));
            assert_eq!(run(unchanged, &binding("9", after, main)), Ok((format!(
                "inventory-comparison-v1 result=conflict format={format} previous=7 candidate=9 added=0 moved=0 \
                 removed=0 unchanged=3 head=unchanged repository_check=match refs_digest=mismatch head_digest=match {scope}"
            ), 1)));
            assert_eq!(run(changed, &binding("9", "unknown", early)), Ok((format!(
                "inventory-comparison-v1 result=incomplete format={format} previous=7 candidate=9 added=2 moved=1 \
                 removed=1 unchanged=1 head=changed repository_check=match refs_digest=missing head_digest=mismatch {scope}"
            ), 2)));
            assert_eq!(run(changed, &binding("8", after, early)), Err("conflicting-transition"));
        }
    }

    #[test]
    fn reads_at_most_one_byte_beyond_the_transcript_limit() {
        let mut stream = io::repeat(b' ');
        let mut input = (&mut stream).take((MAX_TRANSCRIPT_BYTES + 2) as u64);
        assert_eq!(read_summary(&mut input), Err("input-too-large"));
        assert_eq!(input.limit(), 1);
    }
}
