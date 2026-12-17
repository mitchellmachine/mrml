//! Emits candidate-binding declarations from fixed, stock-derived synthetic inputs.

#[path = "mirror_ref_count_inputs.rs"]
mod stock;

use mrml_crypto::Sha256;
use std::process::ExitCode;

const REFS_LIMIT: usize = 4096;
const HEAD_LIMIT: usize = 1024;

fn emit_binding(format: &str, generation: u8, refs: &str, head: &str) {
    assert!(refs.len() <= REFS_LIMIT && head.len() <= HEAD_LIMIT, "synthetic inventory exceeds its bounds");
    let hex_digest = |bytes: &[u8]| -> String {
        Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
    };
    println!(
        "mirror-candidate-binding-v1 repository=owner/fixture object_format={format} generation={generation} \
         refs_sha256={} head_sha256={}",
        hex_digest(refs.as_bytes()),
        hex_digest(head.as_bytes()),
    );
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let selected = args.next();
    let change = args.next();
    let candidate_generation = match args.next() {
        None => 7,
        Some(option) if option == "--transition" => 9,
        Some(_) => return usage(),
    };
    let fixture = stock::inventories().into_iter().find(|fixture| {
        selected.as_deref().and_then(std::ffi::OsStr::to_str) == Some(fixture.format)
    });
    let Some((fixture, change)) = fixture.zip(change.as_deref().and_then(std::ffi::OsStr::to_str))
        .filter(|_| args.next().is_none())
    else {
        return usage();
    };
    let candidate = fixture.candidate.as_str();
    let mixed_refs;
    let (before_refs, after_refs, after_head) = match change {
        "same" => (candidate, candidate, stock::PREVIOUS_HEAD),
        "refs-changed" => {
            let (_, without_early) = candidate.split_once('\n').expect("stock inventory has an early branch");
            (fixture.previous.as_str(), without_early, stock::PREVIOUS_HEAD)
        }
        "refs-and-head-changed" => {
            mixed_refs = candidate
                .split_inclusive('\n')
                .filter(|row| !row.starts_with("refs/tags/new "))
                .collect::<String>();
            (fixture.previous.as_str(), mixed_refs.as_str(), stock::CANDIDATE_HEAD)
        }
        "head-changed" => (candidate, candidate, stock::CANDIDATE_HEAD),
        "head-same-tip" => {
            let refs = fixture.previous.as_str();
            let alternate_head = "refs/heads/old\n";
            let tip = |head: &str| {
                let branch = head.strip_suffix('\n').expect("fixture HEAD has a final LF");
                refs.lines().find_map(|row| {
                    let (name, object) = row.split_once(' ')?;
                    (name == branch).then_some(object)
                }).expect("fixture HEAD names an existing branch")
            };
            assert_eq!(tip(stock::PREVIOUS_HEAD), tip(alternate_head));
            (refs, refs, alternate_head)
        }
        _ => return usage(),
    };
    emit_binding(fixture.format, 7, before_refs, stock::PREVIOUS_HEAD);
    emit_binding(fixture.format, candidate_generation, after_refs, after_head);
    ExitCode::SUCCESS
}

fn usage() -> ExitCode {
    eprintln!("usage: mirror-capture-binding-fixture sha1|sha256 same|refs-changed|head-changed|head-same-tip|refs-and-head-changed [--transition]");
    ExitCode::from(64)
}
