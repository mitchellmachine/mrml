//! Pure development tooling for the local mirror intake preflight.

#[path = "../src/mirror_intake_limits.rs"]
mod intake_limits;
#[path = "mirror_intake_resources.rs"]
pub mod owner;

use std::fmt;

use intake_limits::{MAX_PACK_BYTES, SHA1_STATIC_INDEX_EXPANDED_BYTES};
use mrml_git::{FetchPackLimits, ObjectFormat};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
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

pub struct Declared {
    pub format: ObjectFormat,
    pub pack: u64,
    pub decoded: u64,
    pub objects: u64,
    pub largest: u64,
    pub decoder: Bound,
    pub index: Bound,
    pub scratch_capacity: Option<(u64, u64)>,
}

/// Declared logical fit. It does not verify content or attest storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalFit {
    format: ObjectFormat,
    pack_bytes: u64,
    scratch_bytes: u64,
    scratch_slots: u64,
    decoder_work_upper: u64,
    static_index_expanded_upper: Bound,
}

pub enum Outcome {
    Fit(LogicalFit),
    Over(&'static str, u64, u64),
    Indeterminate,
}

pub struct Assessment {
    pub limits: FetchPackLimits,
    pub scratch_bytes: u64,
    pub decoder_floor: u64,
    pub index_limit: u64,
    pub outcome: Outcome,
}

pub fn assess(input: &Declared) -> Option<Assessment> {
    let limits = FetchPackLimits::production(MAX_PACK_BYTES).expect("mirror pack cap");
    let hash_bytes = input.format.hash_len() as u64;
    if input.pack < 12 + hash_bytes
        || input.objects == 0
        || input.largest > input.decoded
        || (input.format == ObjectFormat::Sha256 && input.index != Bound::Unused)
    {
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

    let outcome = if let Some((budget, used, limit)) = over {
        Outcome::Over(budget, used, limit)
    } else if input.decoder == Bound::Unknown || input.index == Bound::Unknown {
        Outcome::Indeterminate
    } else {
        Outcome::Fit(LogicalFit {
            format: input.format,
            pack_bytes: input.pack,
            scratch_bytes,
            scratch_slots: input.objects,
            decoder_work_upper: decoder_checked,
            static_index_expanded_upper: input.index,
        })
    };
    Some(Assessment { limits, scratch_bytes, decoder_floor, index_limit, outcome })
}
