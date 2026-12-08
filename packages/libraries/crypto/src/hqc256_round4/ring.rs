//! Binary cyclic ring arithmetic for the HQC-256 Round 4 profile.
//! Computes in GF(2)[x]/(x^57637 - 1).

const N: usize = 57_637;
const WORDS: usize = N.div_ceil(64);
const LAST: u64 = (1u64 << (N % 64)) - 1;

fn mul_word(a: u64, b: u64) -> u128 {
    let mut result = 0u128;
    for bit in 0..64 {
        let mask = core::hint::black_box(0u128.wrapping_sub(u128::from((b >> bit) & 1)));
        result ^= ((u128::from(a)) << bit) & mask;
    }
    result
}

pub(super) fn mul(a: &[u64; WORDS], b: &[u64; WORDS], out: &mut [u64; WORDS]) {
    let mut wide = [0u64; 2 * WORDS];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let xy = mul_word(x, y);
            wide[i + j] ^= xy as u64;
            wide[i + j + 1] ^= (xy >> 64) as u64;
        }
    }
    for i in 0..WORDS {
        // Inputs have no bits at or above N, so one fold suffices.
        let high = (wide[i + N / 64] >> (N % 64)) | (wide[i + N / 64 + 1] << (64 - N % 64));
        out[i] = wide[i] ^ high;
    }
    out[WORDS - 1] &= LAST;
    crate::zeroize::volatile_zero(&mut wide);
}

#[test]
fn word_products_match_bit_positions() {
    for i in 0..64 {
        for j in 0..64 {
            assert_eq!(mul_word(1 << i, 1 << j), 1u128 << (i + j));
        }
    }
    assert_eq!(
        mul_word(u64::MAX, u64::MAX),
        0x55555555555555555555555555555555
    );
}

#[cfg(test)]
fn add_term(poly: &mut [u64; WORDS], degree: usize) {
    poly[degree / 64] ^= 1 << (degree % 64);
}

#[test]
fn ring_matches_independent_sparse_convolution_across_the_boundary() {
    let xs = [0, 1, 31, 32, 63, 64, 137, N / 2, N - 66, N - 2, N - 1];
    let ys = [1, 37, 63, 65, 137, 900, N / 2, N - 64, N - 1];
    let (mut a, mut b, mut expected, mut out) = ([0; WORDS], [0; WORDS], [0; WORDS], [0; WORDS]);
    for i in xs {
        add_term(&mut a, i);
    }
    for j in ys {
        add_term(&mut b, j);
    }
    for i in xs {
        for j in ys {
            add_term(&mut expected, (i + j) % N);
        }
    }
    mul(&a, &b, &mut out);
    assert_eq!(out, expected);
    mul(&b, &a, &mut out);
    assert_eq!(out, expected);
}

#[test]
fn dense_all_ones_polynomial_is_idempotent_for_odd_ring_size() {
    let mut ones = [u64::MAX; WORDS];
    ones[WORDS - 1] = LAST;
    let mut output = [0; WORDS];
    mul(&ones, &ones, &mut output);
    assert_eq!(output, ones);
}
