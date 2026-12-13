//! Explicitly built development tool. Inputs are declarations, never paths.

#[path = "../src/mirror_intake_limits.rs"]
mod intake_limits;

use std::{fmt, process::ExitCode};

use intake_limits::{MAX_PACK_BYTES, SHA1_STATIC_INDEX_EXPANDED_BYTES};
use mrml_git::{FetchPackLimits, ObjectFormat};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    Unused,
    Unknown,
    Upper(u64),
}

impl fmt::Display for Bound {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unused => out.write_str("unused"),
            Self::Unknown => out.write_str("unknown"),
            Self::Upper(value) => fmt::Display::fmt(value, out),
        }
    }
}

struct Declared {
    format: ObjectFormat,
    pack: u64,
    decoded: u64,
    objects: u64,
    largest: u64,
    decoder: Bound,
    index: Bound,
    scratch_capacity: Option<(u64, u64)>,
}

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
    let limits = FetchPackLimits::production(MAX_PACK_BYTES).expect("mirror pack cap");
    let hash_bytes = input.format.hash_len() as u64;
    if input.pack < 12 + hash_bytes || input.objects == 0 || input.largest > input.decoded {
        return None;
    }

    // The publisher's scratch writer charges one type byte per object.
    let scratch_bytes = input.decoded.checked_add(input.objects)?;
    // The validator charges a full scan, a second pass excluding the trailer,
    // and reconstructed data. Deltas and their resolution add work.
    let decoder_floor = input.pack.checked_add(input.pack - hash_bytes)?.checked_add(input.decoded)?;
    let decoder_checked = match input.decoder {
        Bound::Upper(upper) if upper >= decoder_floor => upper,
        Bound::Unknown => decoder_floor,
        _ => return None,
    };
    let index_checked = match input.index {
        Bound::Upper(upper) if upper >= input.decoded => upper,
        Bound::Upper(_) => return None,
        _ => 0,
    };
    let index_limit = SHA1_STATIC_INDEX_EXPANDED_BYTES as u64;
    let checks = [
        ("pack", input.pack, limits.max_pack_bytes),
        ("decoded", input.decoded, limits.max_expanded_bytes),
        ("objects", input.objects, u64::from(limits.max_objects)),
        ("individual", input.largest, limits.max_individual_bytes),
        ("logical-scratch", scratch_bytes, limits.max_expanded_bytes),
        ("decoder", decoder_checked, limits.max_work_units),
        ("static-index", index_checked, index_limit),
    ];
    let declared_scratch = input.scratch_capacity.map(|(bytes, slots)| {
        [("scratch-bytes", scratch_bytes, bytes), ("scratch-slots", input.objects, slots)]
    });
    let over = checks
        .into_iter()
        .chain(declared_scratch.into_iter().flatten())
        .find(|&(_, used, limit)| used > limit);

    let result = if over.is_some() {
        "over-limit"
    } else if input.decoder == Bound::Unknown || input.index == Bound::Unknown {
        "indeterminate"
    } else {
        "within-logical-limits"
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
        Some(ExitCode::from(2))
    } else {
        println!();
        Some(if result == "indeterminate" { ExitCode::from(3) } else { ExitCode::SUCCESS })
    }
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
