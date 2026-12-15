//! Logical assessment of caller-declared mirror intake budgets.

#[path = "mirror_intake_limits.rs"]
mod intake_limits;

use std::fmt;

pub(crate) use intake_limits::MAX_PACK_BYTES;
use intake_limits::SHA1_STATIC_INDEX_EXPANDED_BYTES;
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

impl LogicalFit {
    pub fn pack_bytes(&self) -> u64 {
        self.pack_bytes
    }

    pub fn scratch_bytes(&self) -> u64 {
        self.scratch_bytes
    }

    pub fn scratch_slots(&self) -> u64 {
        self.scratch_slots
    }
}

pub enum Outcome {
    Fit(LogicalFit),
    Over(&'static str, u64, u64),
    Indeterminate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deficit {
    pub budget: &'static str,
    pub required: u64,
    pub limit: u64,
}

impl Deficit {
    fn exceeded(budget: &'static str, required: u64, limit: u64) -> Option<Self> {
        (required > limit).then_some(Self { budget, required, limit })
    }
}

pub struct Assessment {
    pub limits: FetchPackLimits,
    pub scratch_bytes: u64,
    pub decoder_floor: u64,
    pub index_limit: u64,
    pub outcome: Outcome,
    deficits: [Option<Deficit>; 9],
}

impl Assessment {
    /// Known deficits in the same order as the default first-blocker result.
    pub fn deficits(&self) -> impl Iterator<Item = &Deficit> {
        self.deficits.iter().flatten()
    }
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
        Bound::Upper(upper) if upper >= input.decoded => Some(upper),
        Bound::Upper(_) => return None,
        _ => None,
    };
    let index_limit = SHA1_STATIC_INDEX_EXPANDED_BYTES as u64;
    let (scratch_bytes_deficit, scratch_slots_deficit) = match input.scratch_capacity {
        Some((bytes, slots)) => (
            Deficit::exceeded("scratch-bytes", scratch_bytes, bytes),
            Deficit::exceeded("scratch-slots", input.objects, slots),
        ),
        None => (None, None),
    };
    let deficits = [
        Deficit::exceeded("pack", input.pack, limits.max_pack_bytes),
        Deficit::exceeded("decoded", input.decoded, limits.max_expanded_bytes),
        Deficit::exceeded("objects", input.objects, u64::from(limits.max_objects)),
        Deficit::exceeded("individual", input.largest, limits.max_individual_bytes),
        Deficit::exceeded("logical-scratch", scratch_bytes, limits.max_expanded_bytes),
        Deficit::exceeded("decoder", decoder_checked, limits.max_work_units),
        index_checked.and_then(|upper| Deficit::exceeded("static-index", upper, index_limit)),
        scratch_bytes_deficit,
        scratch_slots_deficit,
    ];

    let outcome = if let Some(&Deficit { budget, required, limit }) = deficits.iter().flatten().next() {
        Outcome::Over(budget, required, limit)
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
    Some(Assessment { limits, scratch_bytes, decoder_floor, index_limit, outcome, deficits })
}
