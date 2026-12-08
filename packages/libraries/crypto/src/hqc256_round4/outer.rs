//! Shortened Reed–Solomon code for the HQC-256 Round 4 profile.
//! Symbols are in ascending polynomial degree, with data after parity.

const CODEWORD: usize = 90;
const MESSAGE: usize = 32;
const PARITY: usize = CODEWORD - MESSAGE;
const CORRECTION_LIMIT: usize = PARITY / 2;

fn gf_mul<const REDUCE: u8>(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    for _ in 0..8 {
        let bit = core::hint::black_box(0u8.wrapping_sub(b & 1));
        r ^= a & bit;
        let carry = core::hint::black_box(0u8.wrapping_sub(a >> 7));
        a = (a << 1) ^ (REDUCE & carry);
        b >>= 1;
    }
    r
}

fn gf_inverse<const REDUCE: u8>(x: u8) -> u8 {
    // x^254; zero maps to zero, used only with a separate validity mask.
    let mut power = gf_mul::<REDUCE>(x, x);
    let mut inverse = power;
    for _ in 1..7 {
        power = gf_mul::<REDUCE>(power, power);
        inverse = gf_mul::<REDUCE>(inverse, power);
    }
    inverse
}

fn evaluate<const REDUCE: u8>(terms: &[u8], at: u8) -> u8 {
    terms.iter().rev().fold(0, |value, &coefficient| {
        gf_mul::<REDUCE>(value, at) ^ coefficient
    })
}

fn generator<const REDUCE: u8, const ALPHA: u8>() -> [u8; PARITY + 1] {
    let mut polynomial = [0; PARITY + 1];
    polynomial[0] = 1;
    let mut root = ALPHA;
    for degree in 0..PARITY {
        for i in (1..=degree + 1).rev() {
            polynomial[i] = polynomial[i - 1] ^ gf_mul::<REDUCE>(polynomial[i], root);
        }
        polynomial[0] = gf_mul::<REDUCE>(polynomial[0], root);
        root = gf_mul::<REDUCE>(root, ALPHA);
    }
    polynomial
}

pub(super) fn encode<const REDUCE: u8, const ALPHA: u8>(message: &[u8; MESSAGE]) -> [u8; CODEWORD] {
    let divisor = generator::<REDUCE, ALPHA>();
    let mut word = [0; CODEWORD];
    word[PARITY..].copy_from_slice(message);
    for high in (PARITY..CODEWORD).rev() {
        let scale = word[high];
        for (i, &coefficient) in divisor.iter().enumerate() {
            word[high - PARITY + i] ^= gf_mul::<REDUCE>(scale, coefficient);
        }
    }
    word[PARITY..].copy_from_slice(message);
    word
}

fn syndromes<const REDUCE: u8, const ALPHA: u8>(word: &[u8; CODEWORD]) -> [u8; PARITY] {
    let mut out = [0; PARITY];
    let mut alpha_power = ALPHA;
    for value in &mut out {
        *value = evaluate::<REDUCE>(word, alpha_power);
        alpha_power = gf_mul::<REDUCE>(alpha_power, ALPHA);
    }
    out
}

fn nonzero_mask(value: u8) -> u8 {
    let x = u16::from(value);
    0u8.wrapping_sub(((x | x.wrapping_neg()) >> 15) as u8)
}

fn locator<const REDUCE: u8>(syndromes: &[u8; PARITY]) -> ([u8; PARITY + 1], u16) {
    // Berlekamp-Massey with a shifted auxiliary. Its index never depends on
    // the discrepancy or degree. Fixed bounds are smaller than 2^15.
    let mut current = [0; PARITY + 1];
    current[0] = 1;
    let mut auxiliary = [0; PARITY + 1];
    auxiliary[1] = 1;
    let mut previous_discrepancy = 1;
    let mut degree = 0u16;

    for n in 0..PARITY {
        let mut discrepancy = syndromes[n];
        for j in 1..=n {
            discrepancy ^= gf_mul::<REDUCE>(current[j], syndromes[n - j]);
        }
        let scale = gf_mul::<REDUCE>(discrepancy, gf_inverse::<REDUCE>(previous_discrepancy));
        let eligible = (((n as i16) - 2 * (degree as i16)) >> 15) as u8;
        let update = core::hint::black_box(nonzero_mask(discrepancy) & !eligible);
        let old = current;
        for j in 0..=PARITY {
            current[j] ^= gf_mul::<REDUCE>(scale, auxiliary[j]);
        }
        for j in (1..=PARITY).rev() {
            auxiliary[j] = (old[j - 1] & update) | (auxiliary[j - 1] & !update);
        }
        auxiliary[0] = 0;
        previous_discrepancy = (discrepancy & update) | (previous_discrepancy & !update);
        let select = u16::from(update) * 257;
        degree = (((n + 1) as u16).wrapping_sub(degree) & select) | (degree & !select);
    }
    (current, degree)
}

pub(super) fn decode<const REDUCE: u8, const ALPHA: u8>(
    mut received: [u8; CODEWORD],
) -> ([u8; MESSAGE], u8) {
    let mut initial = syndromes::<REDUCE, ALPHA>(&received);
    let (mut locator, degree) = locator::<REDUCE>(&initial);
    let mut omega = [0; PARITY];
    for j in 0..PARITY {
        for i in 0..=j {
            omega[j] ^= gf_mul::<REDUCE>(locator[i], initial[j - i]);
        }
    }
    let mut derivative = [0; PARITY];
    for i in (1..=PARITY).step_by(2) {
        derivative[i - 1] = locator[i];
    }
    let inv_alpha = gf_inverse::<REDUCE>(ALPHA);
    let mut inverse_location = 1;
    let mut roots = 0u8;
    let mut invalid = 0u8;
    for symbol in &mut received {
        let root_mask = core::hint::black_box(!nonzero_mask(evaluate::<REDUCE>(
            &locator,
            inverse_location,
        )));
        let divisor = evaluate::<REDUCE>(&derivative, inverse_location);
        let magnitude = gf_mul::<REDUCE>(
            evaluate::<REDUCE>(&omega, inverse_location),
            gf_inverse::<REDUCE>(divisor),
        );
        invalid |= root_mask & !nonzero_mask(divisor);
        roots += root_mask & 1;
        *symbol ^= root_mask & magnitude;
        inverse_location = gf_mul::<REDUCE>(inverse_location, inv_alpha);
    }
    invalid |= roots ^ degree as u8;
    invalid |= (((CORRECTION_LIMIT as i16) - degree as i16) >> 15) as u8;
    for s in syndromes::<REDUCE, ALPHA>(&received) {
        invalid |= s;
    }
    let message = received[PARITY..].try_into().unwrap();
    crate::zeroize::volatile_zero(&mut initial);
    crate::zeroize::volatile_zero(&mut locator);
    crate::zeroize::volatile_zero(&mut omega);
    crate::zeroize::volatile_zero(&mut derivative);
    crate::zeroize::volatile_zero(&mut received);
    (message, !nonzero_mask(invalid))
}

#[cfg(test)]
fn vectors<const REDUCE: u8, const ALPHA: u8>() {
    for x in 1..=u8::MAX {
        assert_eq!(gf_mul::<REDUCE>(x, gf_inverse::<REDUCE>(x)), 1);
    }
    for count in 0..=CORRECTION_LIMIT {
        let msg = core::array::from_fn(|i| (i as u8).wrapping_mul(131) ^ count as u8);
        let mut word = encode::<REDUCE, ALPHA>(&msg);
        assert_eq!(syndromes::<REDUCE, ALPHA>(&word), [0; PARITY]);
        for i in 0..count {
            let index = (37 * i + count * 13) % CODEWORD;
            word[index] ^= (i * 17 + 1) as u8 | 1;
        }
        assert_eq!(decode::<REDUCE, ALPHA>(word), (msg, 0xff));
    }
    let mut uncorrectable = encode::<REDUCE, ALPHA>(&[0x93; MESSAGE]);
    for (i, v) in uncorrectable
        .iter_mut()
        .enumerate()
        .take(CORRECTION_LIMIT + 1)
    {
        *v ^= i as u8 | 1;
    }
    assert_eq!(decode::<REDUCE, ALPHA>(uncorrectable).1, 0);
}

#[test]
fn conventional_basis_roundtrips_with_every_correctable_weight() {
    vectors::<0x1d, 2>();
}
