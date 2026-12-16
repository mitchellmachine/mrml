//! Explicitly built development tool. Inputs are declarations, never paths.

use std::process::ExitCode;

mod mirror_intake_arguments;

use mirror_intake_arguments::{DeclaredTransition, parse, scratch_margins};
use mrml_gitd_offline_preflight::{Bound, Declared, Outcome, assess};

fn report(
    input: Declared,
    transition: Option<DeclaredTransition>,
    separator: &str,
    all_deficits: bool,
    show_scratch_margin: bool,
) -> Option<ExitCode> {
    let computed = assess(&input)?;
    let limits = computed.limits;
    let scratch_bytes = computed.scratch_bytes;
    let decoder_floor = computed.decoder_floor;
    let index_limit = computed.index_limit;
    let (result, over, status) = match computed.outcome {
        Outcome::Fit(_) => ("within-logical-limits", None, ExitCode::SUCCESS),
        Outcome::Over(budget, required, limit) => {
            ("over-limit", Some((budget, required, limit)), ExitCode::from(2))
        }
        Outcome::Indeterminate => ("indeterminate", None, ExitCode::from(3)),
    };
    let (declared_bytes, declared_slots) = match input.scratch_capacity {
        Some((bytes, slots)) => (Bound::Upper(bytes), Bound::Upper(slots)),
        None => (Bound::Unknown, Bound::Unknown),
    };
    print!(
        "mirror-intake-preflight-v1{separator}result={result}{separator}backing=unverified\
         {separator}format={}{separator}pack_bytes={}{separator}pack_limit={}\
         {separator}decoded_bytes={}{separator}decoded_limit={}{separator}objects={}\
         {separator}object_limit={}{separator}largest_object={}{separator}individual_limit={}\
         {separator}scratch_bytes={scratch_bytes}{separator}scratch_limit={}\
         {separator}scratch_file_slots={}{separator}declared_scratch_bytes={declared_bytes}\
         {separator}declared_scratch_slots={declared_slots}{separator}decoder_work_floor={decoder_floor}\
         {separator}decoder_work_upper={}{separator}decoder_work_limit={}\
         {separator}static_index_expanded_upper={}{separator}static_index_expanded_limit={index_limit}",
        input.format.name(),
        input.pack,
        limits.max_pack_bytes,
        input.decoded,
        limits.max_expanded_bytes,
        input.objects,
        limits.max_objects,
        input.largest,
        limits.max_individual_bytes,
        limits.max_expanded_bytes,
        input.objects,
        input.decoder,
        limits.max_work_units,
        input.index,
    );
    if let Some((budget, required, limit)) = over {
        print!("{separator}exceeded={budget}{separator}required={required}{separator}limit={limit}");
    }
    if let Some(DeclaredTransition { expected_active, proposed }) = transition {
        let expected = expected_active.map_or_else(|| "none".to_owned(), |value| value.to_string());
        print!(
            "{separator}generations=declared{separator}expected_active_generation={expected}\
             {separator}proposed_generation={proposed}"
        );
    }
    if all_deficits {
        let mut deficits = computed.deficits().peekable();
        print!("{separator}deficits=");
        if deficits.peek().is_none() {
            print!("none");
        }
        for (i, deficit) in deficits.enumerate() {
            let delimiter = if i == 0 { "" } else { "," };
            print!("{delimiter}{}:{}:{}", deficit.budget, deficit.required, deficit.limit);
        }
    }
    if show_scratch_margin {
        let margin = scratch_margins(separator, scratch_bytes, input.objects, input.scratch_capacity);
        print!("{margin}");
    }
    println!();
    Some(status)
}

fn run(args: &[String], separator: &str) -> Option<ExitCode> {
    let (all_deficits, args) = match args {
        [flag, rest @ ..] if flag == "--all-deficits" => (true, rest),
        _ => (false, args),
    };
    let (show_scratch_margin, args) = match args {
        [flag, rest @ ..] if flag == "--scratch-margin" => (true, rest),
        _ => (false, args),
    };
    let (transition, budgets) = match args {
        [flag, expected, proposed, budgets @ ..] if flag == "--generations" => {
            (Some(DeclaredTransition::parse(expected, proposed)?), budgets)
        }
        _ => (None, args),
    };
    report(parse(budgets)?, transition, separator, all_deficits, show_scratch_margin)
}

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<_>>>();
    let (separator, args) = match args.as_deref() {
        Some([flag, format, rest @ ..]) if flag == "--output" && format == "structured" => {
            ("|", rest)
        }
        Some(args) => (" ", args),
        None => (" ", &[][..]),
    };
    if let Some(exit) = run(args, separator) {
        return exit;
    }
    println!("mirror-intake-preflight-v1{separator}result=usage{separator}backing=unverified");
    ExitCode::from(64)
}

#[cfg(test)]
mod tests {
    use super::{ExitCode, parse, run, scratch_margins};

    #[test]
    fn scratch_margin_distinguishes_spare_exact_short_and_unknown() {
        assert_eq!(
            scratch_margins("|", 42, 2, Some((43, 2))),
            "|scratch_bytes_margin=remaining:1|scratch_slots_margin=remaining:0",
        );
        assert_eq!(
            scratch_margins(" ", 42, 2, Some((0, 3))),
            " scratch_bytes_margin=short:42 scratch_slots_margin=remaining:1",
        );
        assert_eq!(
            scratch_margins("|", 42, 2, None),
            "|scratch_bytes_margin=unknown|scratch_slots_margin=unknown",
        );
    }

    #[test]
    fn scratch_margin_distinguishes_one_byte_short_from_one_slot_short() {
        for (bytes, slots, status, margins) in [
            ("68", "4", ExitCode::SUCCESS, "|scratch_bytes_margin=remaining:0|scratch_slots_margin=remaining:0"),
            ("67", "4", ExitCode::from(2), "|scratch_bytes_margin=short:1|scratch_slots_margin=remaining:0"),
            ("68", "3", ExitCode::from(2), "|scratch_bytes_margin=remaining:0|scratch_slots_margin=short:1"),
        ] {
            let args = ["--scratch-margin", "sha256", "128", "64", "4", "32", "320", "unused", bytes, slots]
                .map(String::from);
            let declared = parse(&args[1..]).unwrap();
            assert_eq!(scratch_margins("|", 68, 4, declared.scratch_capacity), margins);
            assert_eq!(run(&args, "|"), Some(status));
        }
    }
}
