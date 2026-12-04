//! Compare a proposed v1 online artifact record with a SystemRelease entry
//! and downloaded bytes. A match grants no signature, freshness or install authority.
use mrml_crypto::{Sha3_512, Sha512};

pub fn artifact_bytes_match(
    record: &[u8],
    expected_generation: u64,
    expected_id: &str,
    expected_version: u64,
    release_digest: &[u8; 64],
    bytes: &[u8],
) -> bool {
    let Some((&id_len, fields)) = record.split_first() else {
        return false;
    };
    let Some((id, fields)) = fields.split_at_checked(usize::from(id_len)) else {
        return false;
    };
    let Ok(size) = u64::try_from(bytes.len()) else {
        return false;
    };
    // generation, artifact version, byte count, then two tagged 64-byte hashes.
    if id.is_empty()
        || id != expected_id.as_bytes()
        || fields.len() != 154
        || expected_generation == 0
        || expected_version == 0
        || fields[..8] != expected_generation.to_le_bytes()
        || fields[8..16] != expected_version.to_le_bytes()
        || fields[16..24] != size.to_le_bytes()
        || fields[24] != 1
        || fields[89] != 2
        || fields[90..154] != release_digest[..]
    {
        return false;
    }
    let sha512 = Sha512::digest(bytes);
    let sha3 = Sha3_512::digest(bytes);
    fields[25..89] == sha512 && fields[90..154] == sha3
}
