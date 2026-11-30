//! Allocation-free driver input checks shared by the hosted receiver and diagnostic VM.
use super::Sha256;

pub(super) const DESKTOP_5070_TI: (u16, u16, u32) = (0x10de, 0x2c05, 0x030000);

pub(super) fn valid_manifest(target: (u16, u16, u32), record: &[u8], expected: &[u8]) -> bool {
    target == DESKTOP_5070_TI && record == expected
}

pub(super) fn valid_image(bytes: &[u8], size: usize, sha256: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes.len() == size
        && sha256.len() == 64
        && Sha256::digest(bytes)
            .iter()
            .zip(sha256.as_bytes().chunks_exact(2))
            .all(|(&byte, pair)| pair == [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]])
}
