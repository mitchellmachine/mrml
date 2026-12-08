use crate::{Sha3_256, Sha3_512, Shake128, Shake256, zeroize::volatile_zero};

const Q: i32 = 3329;
const N: usize = 256;
pub const ML_KEM_768_ENCAPSULATION_KEY_BYTES: usize = 1184;
pub const ML_KEM_768_DECAPSULATION_KEY_BYTES: usize = 2400;
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;
pub const ML_KEM_1024_ENCAPSULATION_KEY_BYTES: usize = 1568;
pub const ML_KEM_1024_DECAPSULATION_KEY_BYTES: usize = 3168;
pub const ML_KEM_1024_CIPHERTEXT_BYTES: usize = 1568;

#[derive(Clone, Copy)]
struct Poly([i16; N]);
const ZERO: Poly = Poly([0; N]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlKemError {
    Random,
    InvalidEncapsulationKey,
    InvalidDecapsulationKey,
}
impl core::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Random => "cryptographic randomness failed",
            Self::InvalidEncapsulationKey => "invalid ML-KEM encapsulation key",
            Self::InvalidDecapsulationKey => "invalid ML-KEM decapsulation key",
        })
    }
}
impl core::error::Error for MlKemError {}

fn modulus(value: i64) -> i16 {
    let remainder = value % Q as i64;
    (remainder + ((remainder >> 63) & Q as i64)) as i16
}
fn bit_reverse7(mut value: usize) -> usize {
    let mut output = 0;
    for _ in 0..7 {
        output = (output << 1) | (value & 1);
        value >>= 1;
    }
    output
}
fn power(mut base: i32, mut exponent: usize) -> i16 {
    let mut output = 1i64;
    while exponent > 0 {
        if exponent & 1 != 0 {
            output = output * base as i64 % Q as i64;
        }
        base = (base as i64 * base as i64 % Q as i64) as i32;
        exponent >>= 1;
    }
    output as i16
}
fn zeta(index: usize) -> i16 {
    power(17, bit_reverse7(index))
}

fn ntt(mut poly: Poly) -> Poly {
    let mut index = 1;
    let mut length = 128;
    while length >= 2 {
        let mut start = 0;
        while start < N {
            let root = zeta(index) as i64;
            index += 1;
            for position in start..start + length {
                let product = root * poly.0[position + length] as i64;
                let value = poly.0[position] as i64;
                poly.0[position + length] = modulus(value - product);
                poly.0[position] = modulus(value + product);
            }
            start += 2 * length;
        }
        length /= 2;
    }
    poly
}
fn inverse_ntt(mut poly: Poly) -> Poly {
    let mut index = 127usize;
    let mut length = 2;
    while length <= 128 {
        let mut start = 0;
        while start < N {
            let root = zeta(index) as i64;
            index -= 1;
            for position in start..start + length {
                let value = poly.0[position] as i64;
                let other = poly.0[position + length] as i64;
                poly.0[position] = modulus(value + other);
                poly.0[position + length] = modulus(root * (other - value));
            }
            start += 2 * length;
        }
        length *= 2;
    }
    for value in &mut poly.0 {
        *value = modulus(*value as i64 * 3303);
    }
    poly
}
fn multiply_ntt(left: &Poly, right: &Poly) -> Poly {
    let mut output = ZERO;
    for index in 0..128 {
        let root = power(17, 2 * bit_reverse7(index) + 1) as i64;
        let a0 = left.0[2 * index] as i64;
        let a1 = left.0[2 * index + 1] as i64;
        let b0 = right.0[2 * index] as i64;
        let b1 = right.0[2 * index + 1] as i64;
        output.0[2 * index] = modulus(a0 * b0 + a1 * b1 * root);
        output.0[2 * index + 1] = modulus(a0 * b1 + a1 * b0);
    }
    output
}
fn add_assign(left: &mut Poly, right: &Poly) {
    for i in 0..N {
        left.0[i] = modulus(left.0[i] as i64 + right.0[i] as i64);
    }
}
fn sub(left: &Poly, right: &Poly) -> Poly {
    let mut output = ZERO;
    for i in 0..N {
        output.0[i] = modulus(left.0[i] as i64 - right.0[i] as i64);
    }
    output
}

fn encode<const D: usize>(poly: &Poly, output: &mut [u8]) {
    output.fill(0);
    for i in 0..N {
        let value = poly.0[i] as u16;
        for bit in 0..D {
            output[(i * D + bit) / 8] |= (((value >> bit) & 1) as u8) << ((i * D + bit) % 8);
        }
    }
}
fn decode<const D: usize>(input: &[u8]) -> Poly {
    let mut output = ZERO;
    let modulus_value = if D == 12 { Q } else { 1 << D };
    for i in 0..N {
        let mut value = 0i32;
        for bit in 0..D {
            value |= (((input[(i * D + bit) / 8] >> ((i * D + bit) % 8)) & 1) as i32) << bit;
        }
        output.0[i] = (value % modulus_value) as i16;
    }
    output
}
fn raw_12_is_canonical(input: &[u8]) -> bool {
    for i in 0..N {
        let mut value = 0u16;
        for bit in 0..12 {
            value |= (((input[(i * 12 + bit) / 8] >> ((i * 12 + bit) % 8)) & 1) as u16) << bit;
        }
        if value >= Q as u16 {
            return false;
        }
    }
    true
}
fn compress<const D: usize>(poly: &Poly) -> Poly {
    let mut output = ZERO;
    let scale = 1i64 << D;
    for i in 0..N {
        output.0[i] =
            ((((poly.0[i] as i64 * scale) + (Q as i64 / 2)) / Q as i64) & (scale - 1)) as i16;
    }
    output
}
fn decompress<const D: usize>(poly: &Poly) -> Poly {
    let mut output = ZERO;
    for i in 0..N {
        output.0[i] = ((Q as i64 * poly.0[i] as i64 + (1i64 << (D - 1))) >> D) as i16;
    }
    output
}

fn sample_ntt(seed: &[u8; 32], column: u8, row: u8) -> Poly {
    let mut input = [0u8; 34];
    input[..32].copy_from_slice(seed);
    input[32] = column;
    input[33] = row;
    let mut output = ZERO;
    let mut count = 0;
    Shake128::for_each_block(&input, |block| {
        for &[b0, b1, b2] in block.as_chunks::<3>().0 {
            let first = b0 as i32 + 256 * (b1 as i32 & 15);
            let second = (b1 as i32 >> 4) + 16 * b2 as i32;
            for sample in [first, second] {
                if sample < Q {
                    output.0[count] = sample as i16;
                    count += 1;
                    if count == N {
                        return false;
                    }
                }
            }
        }
        true
    });
    output
}
fn sample_cbd(seed: &[u8; 32], nonce: u8) -> Poly {
    const ETA: usize = 2;
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    input[32] = nonce;
    let mut stream = [0u8; 128];
    let mut hash = Shake256::new();
    hash.update(&input);
    hash.finalize_secret(&mut stream, volatile_zero);
    volatile_zero(&mut input);
    let mut output = ZERO;
    for i in 0..N {
        let mut left = 0;
        let mut right = 0;
        for bit in 0..ETA {
            left += ((stream[(2 * i * ETA + bit) / 8] >> ((2 * i * ETA + bit) % 8)) & 1) as i32;
            let at = 2 * i * ETA + ETA + bit;
            right += ((stream[at / 8] >> (at % 8)) & 1) as i32;
        }
        output.0[i] = modulus((left - right) as i64);
    }
    volatile_zero(&mut stream);
    output
}
fn matrix<const K: usize>(seed: &[u8; 32]) -> [[Poly; K]; K] {
    let mut output = [[ZERO; K]; K];
    for row in 0..K {
        for column in 0..K {
            output[row][column] = sample_ntt(seed, column as u8, row as u8);
        }
    }
    output
}

fn pke_keygen<const K: usize>(seed: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    let mut expanded_input = [0u8; 33];
    expanded_input[..32].copy_from_slice(seed);
    expanded_input[32] = K as u8;
    let mut expanded = Sha3_512::digest(&expanded_input);
    volatile_zero(&mut expanded_input);
    let rho: [u8; 32] = expanded[..32].try_into().unwrap();
    let sigma: &[u8; 32] = expanded[32..].try_into().unwrap();
    let a = matrix::<K>(&rho);
    let mut secret = [ZERO; K];
    let mut error = [ZERO; K];
    for i in 0..K {
        secret[i] = ntt(sample_cbd(sigma, i as u8));
        error[i] = ntt(sample_cbd(sigma, (i + K) as u8));
    }
    let mut public = [ZERO; K];
    for row in 0..K {
        for column in 0..K {
            add_assign(
                &mut public[row],
                &multiply_ntt(&a[row][column], &secret[column]),
            );
        }
        add_assign(&mut public[row], &error[row]);
    }
    for i in 0..K {
        encode::<12>(&public[i], &mut ek[i * 384..(i + 1) * 384]);
        encode::<12>(&secret[i], &mut dk[i * 384..(i + 1) * 384]);
    }
    ek[K * 384..].copy_from_slice(&rho);
    volatile_zero(&mut expanded);
    for poly in secret.iter_mut().chain(error.iter_mut()) {
        volatile_zero(&mut poly.0);
    }
}

fn pke_encrypt<const K: usize, const DU: usize, const DV: usize>(
    ek: &[u8],
    message: &[u8; 32],
    randomness: &[u8; 32],
    ciphertext: &mut [u8],
) {
    let mut public = [ZERO; K];
    for i in 0..K {
        public[i] = decode::<12>(&ek[i * 384..(i + 1) * 384]);
    }
    let rho: [u8; 32] = ek[K * 384..].try_into().unwrap();
    let a = matrix::<K>(&rho);
    let mut y = [ZERO; K];
    let mut e1 = [ZERO; K];
    for i in 0..K {
        y[i] = ntt(sample_cbd(randomness, i as u8));
        e1[i] = sample_cbd(randomness, (i + K) as u8);
    }
    let mut e2 = sample_cbd(randomness, (2 * K) as u8);
    let mut u = [ZERO; K];
    for i in 0..K {
        for j in 0..K {
            add_assign(&mut u[i], &multiply_ntt(&a[j][i], &y[j]));
        }
        u[i] = inverse_ntt(u[i]);
        add_assign(&mut u[i], &e1[i]);
    }
    let mut v = ZERO;
    for i in 0..K {
        add_assign(&mut v, &multiply_ntt(&public[i], &y[i]));
    }
    v = inverse_ntt(v);
    add_assign(&mut v, &e2);
    for i in 0..N {
        let bit = ((message[i / 8] >> (i % 8)) & 1) as i64;
        v.0[i] = modulus(v.0[i] as i64 + bit * ((Q + 1) as i64 / 2));
    }
    let encoded_u = DU * 32;
    for i in 0..K {
        encode::<DU>(
            &compress::<DU>(&u[i]),
            &mut ciphertext[i * encoded_u..(i + 1) * encoded_u],
        );
    }
    encode::<DV>(&compress::<DV>(&v), &mut ciphertext[K * encoded_u..]);
    for poly in y.iter_mut().chain(e1.iter_mut()).chain(u.iter_mut()) {
        volatile_zero(&mut poly.0);
    }
    volatile_zero(&mut e2.0);
    volatile_zero(&mut v.0);
}
fn pke_decrypt<const K: usize, const DU: usize, const DV: usize>(
    dk: &[u8],
    ciphertext: &[u8],
    message: &mut [u8; 32],
) {
    let encoded_u = DU * 32;
    let mut secret = [ZERO; K];
    let mut u = [ZERO; K];
    for i in 0..K {
        secret[i] = decode::<12>(&dk[i * 384..(i + 1) * 384]);
        u[i] = decompress::<DU>(&decode::<DU>(
            &ciphertext[i * encoded_u..(i + 1) * encoded_u],
        ));
    }
    let v = decompress::<DV>(&decode::<DV>(&ciphertext[K * encoded_u..]));
    let mut product = ZERO;
    for i in 0..K {
        let mut term = multiply_ntt(&secret[i], &ntt(u[i]));
        add_assign(&mut product, &term);
        volatile_zero(&mut term.0);
        volatile_zero(&mut secret[i].0);
    }
    let mut inverse = inverse_ntt(product);
    volatile_zero(&mut product.0);
    let mut difference = sub(&v, &inverse);
    volatile_zero(&mut inverse.0);
    let mut bits = compress::<1>(&difference);
    volatile_zero(&mut difference.0);
    encode::<1>(&bits, message);
    volatile_zero(&mut bits.0);
}

fn keygen_core<const K: usize>(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    let (pke, tail) = dk.split_at_mut(K * 384);
    pke_keygen::<K>(d, ek, pke);
    let (stored_ek, tail) = tail.split_at_mut(ek.len());
    stored_ek.copy_from_slice(ek);
    tail[..32].copy_from_slice(&Sha3_256::digest(ek));
    tail[32..].copy_from_slice(z);
}

fn encapsulate_core<const K: usize, const DU: usize, const DV: usize>(
    ek: &[u8],
    message: &[u8; 32],
    ciphertext: &mut [u8],
) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(message);
    input[32..].copy_from_slice(&Sha3_256::digest(ek));
    let mut expanded = Sha3_512::digest(&input);
    let randomness: &[u8; 32] = expanded[32..].try_into().unwrap();
    pke_encrypt::<K, DU, DV>(ek, message, randomness, ciphertext);
    let key = expanded[..32].try_into().unwrap();
    volatile_zero(&mut input);
    volatile_zero(&mut expanded);
    key
}

fn validate_ek<const K: usize>(ek: &[u8]) -> bool {
    (0..K).all(|i| raw_12_is_canonical(&ek[i * 384..(i + 1) * 384]))
}

fn decapsulate_core<const K: usize, const DU: usize, const DV: usize, const C: usize>(
    dk: &[u8],
    ciphertext: &[u8; C],
) -> Result<[u8; 32], MlKemError> {
    let (dk_pke, tail) = dk.split_at(K * 384);
    let (ek, tail) = tail.split_at(K * 384 + 32);
    let (stored_hash, z) = tail.split_at(32);
    let expected_hash = Sha3_256::digest(ek);
    let mut invalid = 0u8;
    for (a, b) in expected_hash.iter().zip(stored_hash) {
        invalid |= a ^ b;
    }
    if invalid != 0 || !validate_ek::<K>(ek) {
        return Err(MlKemError::InvalidDecapsulationKey);
    }
    let mut message = [0u8; 32];
    pke_decrypt::<K, DU, DV>(dk_pke, ciphertext, &mut message);
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(&message);
    input[32..].copy_from_slice(&expected_hash);
    let mut expanded = Sha3_512::digest(&input);
    let randomness: &[u8; 32] = expanded[32..].try_into().unwrap();
    let mut expected_ciphertext = [0u8; C];
    pke_encrypt::<K, DU, DV>(ek, &message, randomness, &mut expected_ciphertext);
    let mut result: [u8; 32] = expanded[..32].try_into().unwrap();
    let mut difference = 0u8;
    for (a, b) in expected_ciphertext.iter().zip(ciphertext) {
        difference |= a ^ b;
    }
    let mut reject_hash = Shake256::new();
    reject_hash.update(z);
    reject_hash.update(ciphertext);
    let mut rejection = [0u8; 32];
    reject_hash.finalize_secret(&mut rejection, volatile_zero);
    let mask = core::hint::black_box(0u8.wrapping_sub((difference != 0) as u8));
    for i in 0..32 {
        result[i] = (result[i] & !mask) | (rejection[i] & mask);
    }
    volatile_zero(&mut message);
    volatile_zero(&mut input);
    volatile_zero(&mut expanded);
    volatile_zero(&mut expected_ciphertext);
    volatile_zero(&mut rejection);
    Ok(result)
}

// Only these two FIPS 203 parameter tuples can reach the shared implementation.
macro_rules! ml_kem_suite {
    ($ek:ident, $dk:ident, $ct:ident, $keygen:ident, $encaps:ident, $decaps:ident,
     $k:literal, $du:literal, $dv:literal, $ek_bytes:ident, $dk_bytes:ident, $ct_bytes:ident) => {
        #[derive(Clone)]
        pub struct $ek(pub [u8; $ek_bytes]);
        pub struct $dk(pub [u8; $dk_bytes]);
        #[derive(Clone)]
        pub struct $ct(pub [u8; $ct_bytes]);

        impl Drop for $dk {
            fn drop(&mut self) {
                volatile_zero(&mut self.0);
            }
        }

        pub fn $keygen() -> Result<($ek, $dk), MlKemError> {
            let mut seeds = [0u8; 64];
            let result = mrml_runtime::fill_random(&mut seeds).map(|()| {
                let mut ek = $ek([0; $ek_bytes]);
                let mut dk = $dk([0; $dk_bytes]);
                let (d, z) = seeds.split_at(32);
                keygen_core::<$k>(
                    d.try_into().unwrap(),
                    z.try_into().unwrap(),
                    &mut ek.0,
                    &mut dk.0,
                );
                (ek, dk)
            });
            volatile_zero(&mut seeds);
            result.map_err(|_| MlKemError::Random)
        }

        pub fn $encaps(ek: &$ek) -> Result<([u8; 32], $ct), MlKemError> {
            if !validate_ek::<$k>(&ek.0) {
                return Err(MlKemError::InvalidEncapsulationKey);
            }
            let mut message = [0u8; 32];
            let result = mrml_runtime::fill_random(&mut message).map(|()| {
                let mut ciphertext = $ct([0; $ct_bytes]);
                let secret = encapsulate_core::<$k, $du, $dv>(&ek.0, &message, &mut ciphertext.0);
                (secret, ciphertext)
            });
            volatile_zero(&mut message);
            result.map_err(|_| MlKemError::Random)
        }

        pub fn $decaps(dk: &$dk, ciphertext: &$ct) -> Result<[u8; 32], MlKemError> {
            decapsulate_core::<$k, $du, $dv, $ct_bytes>(&dk.0, &ciphertext.0)
        }
    };
}

ml_kem_suite!(
    MlKem768EncapsulationKey,
    MlKem768DecapsulationKey,
    MlKem768Ciphertext,
    ml_kem_768_keygen,
    ml_kem_768_encapsulate,
    ml_kem_768_decapsulate,
    3,
    10,
    4,
    ML_KEM_768_ENCAPSULATION_KEY_BYTES,
    ML_KEM_768_DECAPSULATION_KEY_BYTES,
    ML_KEM_768_CIPHERTEXT_BYTES
);
ml_kem_suite!(
    MlKem1024EncapsulationKey,
    MlKem1024DecapsulationKey,
    MlKem1024Ciphertext,
    ml_kem_1024_keygen,
    ml_kem_1024_encapsulate,
    ml_kem_1024_decapsulate,
    4,
    11,
    5,
    ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
    ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    ML_KEM_1024_CIPHERTEXT_BYTES
);

#[cfg(test)]
mod tests {
    use super::*;

    fn keygen_internal(
        d: [u8; 32],
        z: [u8; 32],
    ) -> (MlKem768EncapsulationKey, MlKem768DecapsulationKey) {
        let mut ek = MlKem768EncapsulationKey([0; ML_KEM_768_ENCAPSULATION_KEY_BYTES]);
        let mut dk = MlKem768DecapsulationKey([0; ML_KEM_768_DECAPSULATION_KEY_BYTES]);
        keygen_core::<3>(&d, &z, &mut ek.0, &mut dk.0);
        (ek, dk)
    }

    fn encapsulate_internal(
        ek: &MlKem768EncapsulationKey,
        m: [u8; 32],
    ) -> ([u8; 32], MlKem768Ciphertext) {
        let mut c = MlKem768Ciphertext([0; ML_KEM_768_CIPHERTEXT_BYTES]);
        (encapsulate_core::<3, 10, 4>(&ek.0, &m, &mut c.0), c)
    }
    fn hex32(value: &str) -> [u8; 32] {
        let mut output = [0; 32];
        for (i, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap();
        }
        output
    }
    #[test]
    fn ntt_round_trip() {
        let mut p = ZERO;
        for i in 0..N {
            p.0[i] = (i as i32 % Q) as i16;
        }
        assert_eq!(inverse_ntt(ntt(p)).0, p.0);
    }
    #[test]
    fn kem_round_trip_and_implicit_rejection() {
        let (ek, dk) = keygen_internal([7; 32], [9; 32]);
        assert!(validate_ek::<3>(&ek.0));
        let (shared, ciphertext) = encapsulate_internal(&ek, [11; 32]);
        assert_eq!(ml_kem_768_decapsulate(&dk, &ciphertext).unwrap(), shared);
        let mut altered = ciphertext.clone();
        altered.0[17] ^= 1;
        assert_ne!(ml_kem_768_decapsulate(&dk, &altered).unwrap(), shared);
    }
    #[test]
    fn rejects_noncanonical_public_coefficients() {
        let (mut ek, _) = keygen_internal([3; 32], [5; 32]);
        ek.0[0] = 0xff;
        ek.0[1] |= 0x0f;
        assert!(!validate_ek::<3>(&ek.0));
    }
    #[test]
    fn nist_acvp_keygen_case_26() {
        let d = hex32("E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A0");
        let z = hex32("1CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0");
        let (ek, dk) = keygen_internal(d, z);
        assert_eq!(
            Sha3_256::digest(&ek.0),
            hex32("81e66ef5a7a221619f6a64039cc369843e10df5c859f6959cc3fd8e5272330fd")
        );
        assert_eq!(
            Sha3_256::digest(&dk.0),
            hex32("be81068c104cd6cf8efd800b294f4a15bb8a8050993fd54a2cc428841ef6ca44")
        );
    }
    #[test]
    fn nist_acvp_ml_kem_1024_keygen_case_51() {
        let d = hex32("7C8871D318C2C067887104C7E51C86D10F91CE1EBBFDC1C05584468E878D1114");
        let z = hex32("EF0634E59C78932B723A17FD4053A08B61CEAA9ABEF3B2B16E0D4BABEE33A2A0");
        let mut ek = [0; ML_KEM_1024_ENCAPSULATION_KEY_BYTES];
        let mut dk = [0; ML_KEM_1024_DECAPSULATION_KEY_BYTES];
        keygen_core::<4>(&d, &z, &mut ek, &mut dk);
        assert_eq!(
            Sha3_256::digest(&ek),
            hex32("7317F1A84D2704463868105B28DE355928F470034BABB4002AF8DB751A5B20A0"),
        );
        assert_eq!(
            Sha3_256::digest(&dk),
            hex32("3B987086D8BFEB3085D160D86F7DBF5E0E6BCF1D5ACDBACBF05DDDB120FABB0E"),
        );
    }

    #[test]
    fn ml_kem_1024_runtime_round_trip_and_implicit_rejection() {
        let (mut ek, mut dk) = ml_kem_1024_keygen().unwrap();
        let (key, mut c) = ml_kem_1024_encapsulate(&ek).unwrap();
        assert_eq!(ml_kem_1024_decapsulate(&dk, &c).unwrap(), key);
        c.0[ML_KEM_1024_CIPHERTEXT_BYTES - 1] ^= 1;
        let rejected_key = ml_kem_1024_decapsulate(&dk, &c).unwrap();
        assert_ne!(rejected_key, key);
        assert_eq!(ml_kem_1024_decapsulate(&dk, &c).unwrap(), rejected_key);
        ek.0[0] = 0xff;
        ek.0[1] |= 0x0f;
        assert!(matches!(
            ml_kem_1024_encapsulate(&ek),
            Err(MlKemError::InvalidEncapsulationKey)
        ));
        dk.0[ML_KEM_1024_DECAPSULATION_KEY_BYTES - 64] ^= 1;
        assert_eq!(
            ml_kem_1024_decapsulate(&dk, &c),
            Err(MlKemError::InvalidDecapsulationKey)
        );
    }

    #[test]
    fn external_nist_ml_kem_768_and_1024_vectors() {
        let Some(file) = mrml_runtime::environment_variable("MRML_ACVP_MLKEM_TSV") else {
            return;
        };
        let data = mrml_runtime::read_file(&file).unwrap();
        let string = core::str::from_utf8(&data).unwrap();
        fn decode_hex<const L: usize>(text: &str) -> [u8; L] {
            assert_eq!(text.len(), 2 * L);
            let mut bytes = [0; L];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
            }
            bytes
        }
        let mut counts = [[0usize; 3]; 2];
        for line in string.lines() {
            let mut fields = line.split('\t');
            let mut next = || fields.next().unwrap();
            let set = next();
            let kind = next();
            let case = next();
            fn compare<
                'a,
                const K: usize,
                const DU: usize,
                const DV: usize,
                const EK: usize,
                const DK: usize,
                const C: usize,
            >(
                next: &mut impl FnMut() -> &'a str,
                kind: &str,
                case: &str,
            ) -> usize {
                match kind {
                    "keygen" => {
                        let d = decode_hex::<32>(next());
                        let z = decode_hex::<32>(next());
                        let mut ek = [0u8; EK];
                        let mut dk = [0u8; DK];
                        keygen_core::<K>(&d, &z, &mut ek, &mut dk);
                        assert_eq!(ek, decode_hex::<EK>(next()), "keygen ek case {case}");
                        assert_eq!(dk, decode_hex::<DK>(next()), "keygen dk case {case}");
                        0
                    }
                    "encaps" => {
                        let ek = decode_hex::<EK>(next());
                        let m = decode_hex::<32>(next());
                        let mut c = [0u8; C];
                        let k = encapsulate_core::<K, DU, DV>(&ek, &m, &mut c);
                        assert_eq!(c, decode_hex::<C>(next()), "encaps c case {case}");
                        assert_eq!(k, decode_hex::<32>(next()), "encaps k case {case}");
                        1
                    }
                    "decaps" => {
                        let dk = decode_hex::<DK>(next());
                        let c = decode_hex::<C>(next());
                        let actual = decapsulate_core::<K, DU, DV, C>(&dk, &c).unwrap();
                        assert_eq!(actual, decode_hex::<32>(next()), "decaps case {case}");
                        2
                    }
                    _ => panic!("unexpected vector kind"),
                }
            }
            match set {
                "ML-KEM-768" => {
                    let kind = compare::<3, 10, 4, 1184, 2400, 1088>(&mut next, kind, case);
                    counts[0][kind] += 1;
                }
                "ML-KEM-1024" => {
                    let kind = compare::<4, 11, 5, 1568, 3168, 1568>(&mut next, kind, case);
                    counts[1][kind] += 1;
                }
                _ => panic!("unexpected vector parameter set"),
            }
            assert!(fields.next().is_none());
        }
        assert_eq!(counts, [[25, 25, 10], [25, 25, 10]]);
    }

    #[test]
    fn external_nist_acvp_encapsulation_case() {
        let Some(directory) = mrml_runtime::environment_variable("MRML_ACVP_MLKEM768") else {
            return;
        };
        let read = |name: &str| {
            mrml_runtime::read_file(&mrml_runtime::join_path(&directory, name)).unwrap()
        };
        let ek = MlKem768EncapsulationKey(read("ek.bin")[..].try_into().unwrap());
        let message = read("m.bin")[..].try_into().unwrap();
        let expected_ciphertext = read("c.bin");
        let expected_key = read("k.bin");
        let (key, ciphertext) = encapsulate_internal(&ek, message);
        assert_eq!(&key, &expected_key[..]);
        assert_eq!(&ciphertext.0, &expected_ciphertext[..]);
    }
    #[test]
    fn external_nist_acvp_decapsulation_case() {
        let Some(directory) = mrml_runtime::environment_variable("MRML_ACVP_MLKEM768_DECAP") else {
            return;
        };
        let read = |name: &str| {
            mrml_runtime::read_file(&mrml_runtime::join_path(&directory, name)).unwrap()
        };
        let dk = MlKem768DecapsulationKey(read("dk.bin")[..].try_into().unwrap());
        let ciphertext = MlKem768Ciphertext(read("c.bin")[..].try_into().unwrap());
        let expected = read("k.bin");
        assert_eq!(
            &ml_kem_768_decapsulate(&dk, &ciphertext).unwrap(),
            &expected[..]
        );
    }
}
