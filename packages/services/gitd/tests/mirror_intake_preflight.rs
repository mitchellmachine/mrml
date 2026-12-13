//! Explicitly built development tool. Inputs are declarations, never paths.

use std::process::ExitCode;

use mrml_git::ObjectFormat;
use mrml_gitd_offline_preflight::{Bound, Declared, Outcome, assess};

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn bound(value: &str) -> Option<Bound> {
    match value {
        "unused" => Some(Bound::Unused),
        "unknown" => Some(Bound::Unknown),
        _ => decimal(value).map(Bound::Upper),
    }
}

fn parse(args: &[String]) -> Option<Declared> {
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

fn report(input: Declared) -> Option<ExitCode> {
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
        "mirror-intake-preflight-v1 result={result} backing=unverified format={} \
         pack_bytes={} pack_limit={} decoded_bytes={} decoded_limit={} objects={} object_limit={} \
         largest_object={} individual_limit={} scratch_bytes={scratch_bytes} scratch_limit={} \
         scratch_file_slots={} declared_scratch_bytes={declared_bytes} \
         declared_scratch_slots={declared_slots} decoder_work_floor={decoder_floor} \
         decoder_work_upper={} decoder_work_limit={} static_index_expanded_upper={} \
         static_index_expanded_limit={index_limit}",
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
        println!(" exceeded={budget} required={required} limit={limit}");
    } else {
        println!();
    }
    Some(status)
}

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<_>>>();
    if let Some(exit) = args.as_deref().and_then(parse).and_then(report) {
        return exit;
    }
    println!("mirror-intake-preflight-v1 result=usage backing=unverified");
    ExitCode::from(64)
}
