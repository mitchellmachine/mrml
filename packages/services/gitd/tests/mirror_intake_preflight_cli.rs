//! Runs the standalone preflight with synthetic capacity declarations.

use std::{env, path::Path, process::Command};

const OPTIONS: [&str; 4] = ["--output", "structured", "--all-deficits", "--scratch-margin"];
const USAGE: &str = "mirror-intake-preflight-v1|result=usage|backing=unverified";
const ONE_OBJECT: &str = concat!(
    "|backing=unverified|format=sha256|pack_bytes=53|pack_limit=16777216",
    "|decoded_bytes=0|decoded_limit=67108864|objects=1|object_limit=1000000",
    "|largest_object=0|individual_limit=268435456|scratch_bytes=1",
    "|scratch_limit=67108864|scratch_file_slots=1",
);
const WORK: &str = concat!(
    "|decoder_work_floor=74|decoder_work_upper=74|decoder_work_limit=100663296",
    "|static_index_expanded_upper=unused|static_index_expanded_limit=16777216",
);

fn check(cli: &Path, name: &str, declarations: &[&str], status: i32, record: &str) {
    let output = Command::new(cli)
        .args(OPTIONS)
        .args(declarations)
        .output()
        .unwrap_or_else(|error| panic!("{name}: could not run the standalone preflight: {error}"));
    assert_eq!(output.status.code(), Some(status), "{name}: exit status");
    assert!(output.stderr.is_empty(), "{name}: expected empty stderr");
    assert_eq!(
        String::from_utf8(output.stdout).expect("preflight stdout must be UTF-8"),
        format!("{record}\n"),
        "{name}: stdout",
    );
    println!("{name} exit={status} {record}");
}

fn main() {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let [cli] = args.as_slice() else {
        panic!("usage: mirror-intake-preflight-cli ABSOLUTE_PREFLIGHT_EXECUTABLE");
    };
    let cli = Path::new(cli);
    assert!(cli.is_absolute(), "use the absolute path to the standalone preflight");

    check(cli, "zero-objects-omitted", &["sha256", "44", "0", "0", "0", "56", "unused"], 64, USAGE);
    check(
        cli,
        "zero-objects-explicit-zero",
        &["sha256", "44", "0", "0", "0", "56", "unused", "0", "0"],
        64,
        USAGE,
    );

    let omitted = format!(
        "mirror-intake-preflight-v1|result=within-logical-limits{ONE_OBJECT}\
         |declared_scratch_bytes=unknown|declared_scratch_slots=unknown{WORK}\
         |deficits=none|scratch_bytes_margin=unknown|scratch_slots_margin=unknown"
    );
    check(cli, "one-object-omitted", &["sha256", "53", "0", "1", "0", "74", "unused"], 0, &omitted);

    let zero = format!(
        "mirror-intake-preflight-v1|result=over-limit{ONE_OBJECT}\
         |declared_scratch_bytes=0|declared_scratch_slots=0{WORK}\
         |exceeded=scratch-bytes|required=1|limit=0|deficits=scratch-bytes:1:0,scratch-slots:1:0\
         |scratch_bytes_margin=short:1|scratch_slots_margin=short:1"
    );
    check(
        cli,
        "one-object-explicit-zero",
        &["sha256", "53", "0", "1", "0", "74", "unused", "0", "0"],
        2,
        &zero,
    );
}
