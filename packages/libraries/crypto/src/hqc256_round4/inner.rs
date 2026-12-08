//! Fivefold Reed–Muller (1,7) inner code for the HQC-256 Round 4 profile.

const RM_BITS: usize = 128;
const REPEATS: usize = 5;
const RM_BYTES: usize = RM_BITS * REPEATS / 8;

pub(super) fn encode(symbol: u8) -> [u8; RM_BYTES] {
    let mut bytes = [0; RM_BYTES];
    for block in bytes.chunks_exact_mut(RM_BITS / 8) {
        for x in 0..RM_BITS {
            let bit = ((symbol & x as u8).count_ones() as u8 & 1) ^ (symbol >> 7);
            block[x / 8] |= bit << (x % 8);
        }
    }
    bytes
}

pub(super) fn decode(bytes: &[u8; RM_BYTES]) -> u8 {
    let mut corr = [0i16; RM_BITS];
    for block in bytes.chunks_exact(RM_BITS / 8) {
        for x in 0..RM_BITS {
            corr[x] += 1 - 2 * i16::from((block[x / 8] >> (x % 8)) & 1);
        }
    }
    // Walsh-Hadamard transform of the sum over the repeated copies.
    let mut step = 1;
    while step < RM_BITS {
        for run in corr.chunks_exact_mut(step * 2) {
            let (lo, hi) = run.split_at_mut(step);
            for (a, b) in lo.iter_mut().zip(hi) {
                let (x, y) = (*a, *b);
                *a = x + y;
                *b = x - y;
            }
        }
        step *= 2;
    }
    // All scores are in [-640, 640]. Select the first largest absolute score.
    let mut best = 0i16;
    let mut symbol = 0u8;
    for (i, &value) in corr.iter().enumerate() {
        let sign = value >> 15;
        let score = (value ^ sign) - sign;
        let new_symbol = i as u8 | ((sign as u8 & 1) << 7);
        let replace = core::hint::black_box((best - score) >> 15);
        best = (best & !replace) | (score & replace);
        symbol = (symbol & !(replace as u8)) | (new_symbol & replace as u8);
    }
    crate::zeroize::volatile_zero(&mut corr);
    symbol
}

#[test]
fn every_symbol_roundtrips_and_has_the_expected_distance() {
    let baseline = encode(0);
    for symbol in 0..=u8::MAX {
        let encoded = encode(symbol);
        assert_eq!(decode(&encoded), symbol);
        let distance: u32 = baseline
            .iter()
            .zip(encoded)
            .map(|(l, r)| (l ^ r).count_ones())
            .sum();
        let expected = if symbol == 0 {
            0
        } else if symbol == 128 {
            640
        } else {
            320
        };
        assert_eq!(distance, expected);
    }
}

#[test]
fn every_symbol_recovers_with_159_bit_errors() {
    for symbol in 0..=u8::MAX {
        let mut encoded = encode(symbol);
        for i in 0..159 {
            let offset = (i * 73 + 19) % 640;
            encoded[offset / 8] ^= 1 << (offset % 8);
        }
        assert_eq!(decode(&encoded), symbol);
    }
}

#[test]
fn balanced_repeats_leave_the_remaining_signal() {
    let bytes = encode(0);
    let mut tied = [0u8; RM_BYTES];
    tied[..32].copy_from_slice(&bytes[..32]);
    tied[32..64].fill(255);
    tied[64..].fill(0b0101_0101);
    assert_eq!(decode(&tied), 129);
}
