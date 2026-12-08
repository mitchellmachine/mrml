//! Experimental interop for the April 2023 HQC-256 Round 4 submission.
//!
//! This is a versioned, pre-standard protocol profile; it is not FIPS 207 and
//! must not be silently negotiated in place of a standardized HQC profile.
//! This module is not connected to any protocol by default. Fixed source-level
//! loop schedules and volatile erasure are mitigations, not a proof of
//! constant-time execution or elimination of all secret copies.

mod inner;
mod outer;
mod ring;
use crate::{Shake256, zeroize::volatile_zero};

const N: usize = 57_637;
const WORDS: usize = N.div_ceil(64);
const NB: usize = N.div_ceil(8);
const VB: usize = 7200;
const SEED: usize = 40;
const M: usize = 32;
const W: usize = 131;
const WR: usize = 149;
const KEY_SAMPLER_BYTES: usize = (4 * W).next_multiple_of(8);
const ENC_SAMPLER_BYTES: usize = (4 * WR).next_multiple_of(8);
const PUBLIC_TAIL_MASK: u8 = (1u8 << (N % 8)) - 1;
const PK: usize = SEED + NB;
const SK: usize = SEED + M + PK;
const CT: usize = NB + VB + 16;
type Poly = [u64; WORDS];

pub const ENCAPSULATION_KEY_BYTES: usize = PK;
pub const CIPHERTEXT_BYTES: usize = CT;
pub const SHARED_SECRET_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Random,
    NonCanonicalEncapsulationKey,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Random => "cryptographic randomness failed",
            Self::NonCanonicalEncapsulationKey => "noncanonical Round 4 HQC-256 public key",
        })
    }
}
impl core::error::Error for Error {}

#[derive(Clone)]
pub struct EncapsulationKey([u8; PK]);
impl EncapsulationKey {
    pub fn from_bytes(bytes: [u8; PK]) -> Result<Self, Error> {
        if bytes[PK - 1] & !PUBLIC_TAIL_MASK != 0 {
            return Err(Error::NonCanonicalEncapsulationKey);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; PK] {
        &self.0
    }
}

// Intended for ephemeral use. No byte export or imported raw secrets.
pub struct DecapsulationKey([u8; SK]);
impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        volatile_zero(&mut self.0);
    }
}

#[derive(Clone)]
pub struct Ciphertext([u8; CT]);
impl Ciphertext {
    // Accept exact-width bytes without normalizing them: malformed encodings
    // go through the same implicit rejection boundary as other mismatches.
    pub fn from_bytes(bytes: [u8; CT]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; CT] {
        &self.0
    }
}

/// Generate an independent disposable key pair using the runtime RNG.
pub fn keygen() -> Result<(EncapsulationKey, DecapsulationKey), Error> {
    let mut draws = [0; SEED + M + SEED];
    let result = mrml_runtime::fill_random(&mut draws).map(|()| {
        let (pk, sk) = keygen_from_draws(
            draws[..SEED].try_into().unwrap(),
            draws[SEED..SEED + M].try_into().unwrap(),
            draws[SEED + M..].try_into().unwrap(),
        );
        (EncapsulationKey(pk), DecapsulationKey(sk))
    });
    volatile_zero(&mut draws);
    result.map_err(|_| Error::Random)
}

pub fn encapsulate(ek: &EncapsulationKey) -> Result<(Ciphertext, [u8; 64]), Error> {
    let mut draws = [0; M + 16];
    let result = mrml_runtime::fill_random(&mut draws).map(|()| {
        let (ciphertext, secret) = encapsulate_from_draws(
            &ek.0,
            draws[..M].try_into().unwrap(),
            draws[M..].try_into().unwrap(),
        );
        (Ciphertext(ciphertext), secret)
    });
    volatile_zero(&mut draws);
    result.map_err(|_| Error::Random)
}

/// Return a shared secret, using an implicit fallback key when validation fails.
/// Authenticating a peer requires a separate protocol check.
pub fn decapsulate(dk: &DecapsulationKey, ciphertext: &Ciphertext) -> [u8; 64] {
    decapsulate_exact(&dk.0, &ciphertext.0)
}

fn read_poly(bytes: &[u8]) -> Poly {
    let mut result = [0; WORDS];
    for (i, &b) in bytes.iter().enumerate() {
        result[i / 8] |= u64::from(b) << (8 * (i % 8));
    }
    result[WORDS - 1] &= (1 << (N % 64)) - 1;
    result
}

fn write_poly(poly: &Poly, bytes: &mut [u8]) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (poly[i / 8] >> (8 * (i % 8))) as u8;
    }
}

fn hash(parts: &[&[u8]], tag: u8, out: &mut [u8]) {
    let mut ctx = Shake256::new();
    for part in parts {
        ctx.update(part);
    }
    ctx.update(&[tag]);
    ctx.finalize_secret(out, volatile_zero);
}

fn support_to_poly<const WEIGHT: usize>(positions: &[u32; WEIGHT]) -> Poly {
    let mut poly = [0; WORDS];
    for (j, word) in poly.iter_mut().enumerate() {
        for &p in positions {
            let equal = core::hint::black_box(zero_mask((p >> 6) ^ j as u32));
            *word |= (1u64 << (p & 63)) & (i64::from(equal as i32) as u64);
        }
    }
    poly
}

fn zero_mask(value: u32) -> u32 {
    0u32.wrapping_sub(1 ^ ((value | value.wrapping_neg()) >> 31))
}

fn exact_sample<const WEIGHT: usize>(random: &[u8]) -> Poly {
    // The sampled positions remain secret. Both duplicate detection and
    // conversion to dense words visit public fixed ranges.
    let mut positions = [0u32; WEIGHT];
    for i in (0..WEIGHT).rev() {
        let start = 4 * i;
        let word = u32::from_le_bytes(random[start..start + 4].try_into().unwrap());
        let location = i as u32 + word % (N - i) as u32;
        let mut duplicate = 0;
        for &previous in &positions[i + 1..] {
            duplicate |= zero_mask(previous ^ location);
        }
        let duplicate = core::hint::black_box(duplicate);
        positions[i] = (duplicate & i as u32) | (!duplicate & location);
    }
    let result = support_to_poly(&positions);
    volatile_zero(&mut positions);
    result
}
fn keygen_from_draws(
    sk_seed: &[u8; SEED],
    sigma: &[u8; M],
    pk_seed: &[u8; SEED],
) -> ([u8; PK], [u8; SK]) {
    let mut random = [0u8; 2 * KEY_SAMPLER_BYTES];
    hash(&[sk_seed], 2, &mut random);
    let mut x = exact_sample::<W>(&random);
    let mut y = exact_sample::<W>(&random[KEY_SAMPLER_BYTES..]);
    let mut hb = [0u8; NB];
    hash(&[pk_seed], 2, &mut hb);
    let mut s = [0; WORDS];
    ring::mul(&read_poly(&hb), &y, &mut s);
    for (value, x0) in s.iter_mut().zip(x.iter()) {
        *value ^= x0;
    }
    let mut pk = [0; PK];
    pk[..SEED].copy_from_slice(pk_seed);
    write_poly(&s, &mut pk[SEED..]);
    let mut sk = [0; SK];
    sk[..SEED].copy_from_slice(sk_seed);
    sk[SEED..SEED + M].copy_from_slice(sigma);
    sk[SEED + M..].copy_from_slice(&pk);
    volatile_zero(&mut random);
    volatile_zero(&mut x);
    volatile_zero(&mut y);
    (pk, sk)
}

fn encrypt(pk: &[u8; PK], message: &[u8; M], salt: &[u8; 16]) -> [u8; CT] {
    let mut theta = [0u8; 64];
    hash(&[message, pk, salt], 3, &mut theta);
    let mut random = [0u8; 3 * ENC_SAMPLER_BYTES];
    hash(&[&theta[..SEED]], 2, &mut random);
    let mut r1 = exact_sample::<WR>(&random);
    let mut r2 = exact_sample::<WR>(&random[ENC_SAMPLER_BYTES..]);
    let mut e = exact_sample::<WR>(&random[2 * ENC_SAMPLER_BYTES..]);
    let mut h = [0u8; NB];
    hash(&[&pk[..SEED]], 2, &mut h);
    let mut product = [0; WORDS];
    ring::mul(&read_poly(&h), &r2, &mut product);
    for (u0, r10) in product.iter_mut().zip(r1.iter()) {
        *u0 ^= r10;
    }
    let mut ct = [0; CT];
    write_poly(&product, &mut ct[..NB]);
    ring::mul(&read_poly(&pk[SEED..]), &r2, &mut product);
    for (v0, e0) in product.iter_mut().zip(e.iter()) {
        *v0 ^= e0;
    }
    let mut word = outer::encode::<0x1d, 2>(message);
    let mut vb = [0; VB];
    write_poly(&product, &mut vb);
    for (&symbol, chunk) in word.iter().zip(vb.chunks_exact_mut(80)) {
        for (v0, c0) in chunk.iter_mut().zip(inner::encode(symbol)) {
            *v0 ^= c0;
        }
    }
    ct[NB..NB + VB].copy_from_slice(&vb);
    ct[NB + VB..].copy_from_slice(salt);
    volatile_zero(&mut theta);
    volatile_zero(&mut random);
    volatile_zero(&mut r1);
    volatile_zero(&mut r2);
    volatile_zero(&mut e);
    volatile_zero(&mut word);
    volatile_zero(&mut vb);
    volatile_zero(&mut product);
    ct
}

fn encapsulate_from_draws(
    pk: &[u8; PK],
    message: &[u8; M],
    salt: &[u8; 16],
) -> ([u8; CT], [u8; 64]) {
    let ct = encrypt(pk, message, salt);
    let mut key = [0; 64];
    hash(&[message, &ct[..NB + VB]], 4, &mut key);
    (ct, key)
}

fn decapsulate_exact(sk: &[u8; SK], ct: &[u8; CT]) -> [u8; 64] {
    let mut random = [0u8; 2 * KEY_SAMPLER_BYTES];
    hash(&[&sk[..SEED]], 2, &mut random);
    let mut y = exact_sample::<W>(&random[KEY_SAMPLER_BYTES..]);
    let (u, v) = ct[..NB + VB].split_at(NB);
    let mut reduced = [0; WORDS];
    ring::mul(&read_poly(u), &y, &mut reduced);
    let mut received = [0u8; VB];
    write_poly(&reduced, &mut received);
    for (t, v0) in received.iter_mut().zip(v) {
        *t ^= v0;
    }
    let mut word = [0u8; 90];
    for (w, chunk) in word.iter_mut().zip(received.chunks_exact(80)) {
        *w = inner::decode(chunk.try_into().unwrap());
    }
    let (mut message, code_mask) = outer::decode::<0x1d, 2>(word);
    let pk = (&sk[SEED + M..]).try_into().unwrap();
    let salt = (&ct[NB + VB..]).try_into().unwrap();
    let mut verification = encrypt(pk, &message, salt);
    let mut mismatch = 0u32;
    for (a, b) in verification.iter().zip(ct) {
        mismatch |= u32::from(a ^ b);
    }
    let valid = core::hint::black_box((zero_mask(mismatch) as u8) & code_mask);
    for (i, b) in message.iter_mut().enumerate() {
        *b = (*b & valid) | (sk[SEED + i] & !valid);
    }
    let mut out = [0; 64];
    hash(&[&message, &ct[..NB + VB]], 4, &mut out);
    volatile_zero(&mut random);
    volatile_zero(&mut y);
    volatile_zero(&mut reduced);
    volatile_zero(&mut received);
    volatile_zero(&mut word);
    volatile_zero(&mut message);
    volatile_zero(&mut verification);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha3_256;

    fn read_into(src: &str, dst: &mut [u8]) {
        assert_eq!(src.len(), 2 * dst.len());
        for (i, b) in dst.iter_mut().enumerate() {
            *b = u8::from_str_radix(&src[i * 2..i * 2 + 2], 16).unwrap();
        }
    }

    fn hex<const L: usize>(s: &str) -> [u8; L] {
        let mut b = [0; L];
        read_into(s, &mut b);
        b
    }

    /// HQC team archive_submissions.zip, hqc-submission_2023-04-30.zip;
    /// first published HQC-256 reference intermediate values. Public fixture
    /// key material is generated only within this test.
    #[test]
    fn archived_round4_keygen_encapsulation_and_decapsulation() {
        let sk_seed =
            hex("e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd57d05362054e288b");
        let sigma = hex("d46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c9c05191bf7a630ad");
        let pk_seed =
            hex("64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a95f55cfdb167ca58126c84703cd31b843");
        let (pk, sk) = keygen_from_draws(&sk_seed, &sigma, &pk_seed);
        assert_eq!(
            Sha3_256::digest(&pk),
            hex("3971373641F8B6E7D97234F65A49E22496D186B6C0BABF25422C11FC624F0E2D")
        );
        assert_eq!(
            Sha3_256::digest(&sk),
            hex("BE631FFBBEEC8EC8DF21714A35215745F0F744B829F2A59C82224E5A8BE62249")
        );
        let message = hex("9f56a5111a2ff20161aed9215a63e505f270c98cf2febe643ccb6ef94d955c2d");
        let salt = hex("6db55770d02c336a6c6bd770128d3d09");
        let (ct, key) = encapsulate_from_draws(&pk, &message, &salt);
        assert_eq!(
            Sha3_256::digest(&ct),
            hex("F3123A02CEDF4D16024BCCBBBD4B2482838C8ABE9586D0AA99BCB51B6DDF5769")
        );
        assert_eq!(
            key,
            hex(
                "00b3e46bdf51497833b3f9f3727d31efb8dd8b6ec3c5c6f3bd251a29405adeeb3089447d1baf87063878e15be50af1aa89d8fa891f41fcd2d92f2a5f74de5d25"
            )
        );
        assert_eq!(decapsulate_exact(&sk, &ct), key);
        let mut altered = ct;
        altered[NB - 1] |= 0x80;
        let mut expected = [0; 64];
        hash(&[&sigma, &altered[..NB + VB]], 4, &mut expected);
        assert_eq!(decapsulate_exact(&sk, &altered), expected);
    }

    #[test]
    fn hosted_public_byte_boundary_and_runtime_entropy() {
        let (pk, sk) = keygen().unwrap();
        let mut invalid = *pk.as_bytes();
        invalid[PK - 1] |= 0x80;
        assert!(matches!(
            EncapsulationKey::from_bytes(invalid),
            Err(Error::NonCanonicalEncapsulationKey)
        ));
        let pk = EncapsulationKey::from_bytes(*pk.as_bytes()).unwrap();
        let (ct, expected) = encapsulate(&pk).unwrap();
        let ct = Ciphertext::from_bytes(*ct.as_bytes());
        assert_eq!(decapsulate(&sk, &ct), expected);
    }

    #[test]
    fn external_round4_hqc256_decapsulation_vectors() {
        let Some(path) = mrml_runtime::environment_variable("MRML_HQC256_ROUND4_KAT") else {
            return;
        };
        let file = mrml_runtime::read_file(&path).unwrap();
        let text = core::str::from_utf8(&file).unwrap();
        let mut cases = 0;
        let mut sk = [0; SK];
        let mut ct = [0; CT];
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("sk = ") {
                read_into(value, &mut sk);
            } else if let Some(value) = line.strip_prefix("ct = ") {
                read_into(value, &mut ct);
            } else if let Some(value) = line.strip_prefix("ss = ") {
                let expected = hex(value);
                assert!(decapsulate_exact(&sk, &ct) == expected, "case {cases}");
                cases += 1;
            }
        }
        assert_eq!(cases, 100);
    }
}
