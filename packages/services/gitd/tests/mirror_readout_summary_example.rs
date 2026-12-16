//! Portable stdin caller for versioned Gitd readout summaries.

mod mirror_readout_summary;

use std::io::{self, Read};
use std::process::ExitCode;

use mirror_readout_summary::{MAX_TRANSCRIPT_BYTES, ParseError, SummaryV1};

const HELP: &str = concat!(
    "usage: mirror-readout-summary [--help]\n",
    "Read up to 4096 bytes of captured mirror-status, mirror-ref-counts-v1, and ",
    "mirror-intake-preview-compare-v1 records from stdin.\n",
    "Supply at most one record of each kind. Use counts-only inventory records.\n",
    "The summary reports supplied data with unchecked association and unverified backing.",
);

fn read_summary(input: impl Read) -> Result<SummaryV1, &'static str> {
    let mut transcript = String::new();
    input.take((MAX_TRANSCRIPT_BYTES + 1) as u64).read_to_string(&mut transcript)
        .map_err(|_| "unreadable-input")?;
    SummaryV1::parse(&transcript).map_err(|error| match error {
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
    if let Some(option) = args.next() {
        if option == "--help" && args.next().is_none() {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        eprintln!("usage: mirror-readout-summary [--help]");
        return ExitCode::from(64);
    }
    match read_summary(io::stdin().lock()) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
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
    fn reads_at_most_one_byte_beyond_the_transcript_limit() {
        let mut stream = io::repeat(b' ');
        let mut input = (&mut stream).take((MAX_TRANSCRIPT_BYTES + 2) as u64);
        assert_eq!(read_summary(&mut input), Err("input-too-large"));
        assert_eq!(input.limit(), 1);
    }
}
