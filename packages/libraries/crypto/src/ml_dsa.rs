//! Allocation-free ML-DSA-65 (FIPS 204); retained for legacy compatibility.
const K: usize = 6;
const L: usize = 5;
const ETA: i32 = 4;
const ETA_BITS: usize = 4;
const ETA_REJECTION_LIMIT: u8 = 9;
const TAU: usize = 49;
const BETA: i32 = 196;
const OMEGA: usize = 55;
const CTILDE_BYTES: usize = 48;

#[path = "ml_dsa_core.rs"]
mod implementation;

pub use implementation::{
    PUBLIC_KEY_BYTES as ML_DSA_65_PUBLIC_KEY_BYTES, SECRET_KEY_BYTES as ML_DSA_65_SECRET_KEY_BYTES,
    SIGNATURE_BYTES as ML_DSA_65_SIGNATURE_BYTES, keygen as ml_dsa_65_keygen,
    sign as ml_dsa_65_sign, verify as ml_dsa_65_verify,
};
#[cfg(feature = "runtime")]
pub use implementation::{
    keygen_random as ml_dsa_65_keygen_random, sign_randomized as ml_dsa_65_sign_randomized,
};

#[cfg(test)]
use implementation::{
    GAMMA1, GAMMA2, MAX_REJECTIONS, N, POLYETA_BYTES, POLYZ_BYTES, Q, decode_signature, encode_z,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaError {
    BufferLength,
    ContextTooLong,
    InvalidKey,
    InvalidSignature,
    RejectionLimit,
    SamplingLimit,
    Random,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha3_256;

    #[test]
    fn fips204_2026_errata_bounds_are_preserved() {
        // For ML-DSA-65, (q - 1) / (2 * gamma2) - 1 is 15. The bit mask in
        // use_hint therefore implements the corrected Algorithm 40 range.
        assert_eq!((Q - 1) / (2 * GAMMA2) - 1, 15);
        assert!(MAX_REJECTIONS >= 821);
    }

    fn hex32(value: &str) -> [u8; 32] {
        let mut output = [0u8; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    fn fixture_hex<const N: usize>(value: &str) -> [u8; N] {
        let mut output = [0u8; N];
        let mut nybbles = value.bytes().filter(|byte| !byte.is_ascii_whitespace());
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("non-hex fixture byte"),
        };
        for byte in &mut output {
            *byte = (digit(nybbles.next().expect("short hex fixture")) << 4)
                | digit(nybbles.next().expect("short hex fixture"));
        }
        assert!(nybbles.next().is_none(), "long hex fixture");
        output
    }

    #[test]
    fn nist_acvp_fips204_keygen_case_26() {
        let seed = hex32("A991FD42B071D49C48AE3E75C647459E0DAAD1E1BA356A04801912D3294BCFF8");
        let mut public = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&seed, &mut public, &mut secret).unwrap();
        assert_eq!(
            Sha3_256::digest(&public),
            hex32("0083e4d4f562780dd5ef685c88db5afcdac44d1b4be5e4253d0de771100316f3")
        );
        assert_eq!(
            Sha3_256::digest(&secret),
            hex32("9a6fe5796bc8b61c6eb274cc5905b3d3ce21693c9e7fd32db79b1cff49e93717")
        );
    }

    #[test]
    fn nist_acvp_fips204_siggen_case_41() {
        // NIST ACVP-Server internal projection, pinned at
        // 975de31eb83d87039ec88934fdc47d8c312b892d, ML-DSA-65 tcId 41.
        let secret = fixture_hex::<ML_DSA_65_SECRET_KEY_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-siggen-41-secret.hex"
        ));
        let context = fixture_hex::<11>(include_str!(
            "testdata/nist-acvp-fips204-siggen-41-context.hex"
        ));
        let message = fixture_hex::<1>(include_str!(
            "testdata/nist-acvp-fips204-siggen-41-message.hex"
        ));
        let expected = fixture_hex::<ML_DSA_65_SIGNATURE_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-siggen-41-signature.hex"
        ));
        assert_eq!(secret.len(), ML_DSA_65_SECRET_KEY_BYTES);
        assert_eq!(expected.len(), ML_DSA_65_SIGNATURE_BYTES);
        let mut signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(&secret, &context, &message, &[0u8; 32], &mut signature).unwrap();
        assert_eq!(&signature, &expected[..]);
    }

    #[test]
    fn nist_acvp_fips204_sigver_cases() {
        // Same pinned NIST projection: tcId 33 is valid and tcId 31 is invalid.
        let valid_public = fixture_hex::<ML_DSA_65_PUBLIC_KEY_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-sigver-33-public.hex"
        ));
        let valid_context = fixture_hex::<142>(include_str!(
            "testdata/nist-acvp-fips204-sigver-33-context.hex"
        ));
        let valid_message = fixture_hex::<1481>(include_str!(
            "testdata/nist-acvp-fips204-sigver-33-message.hex"
        ));
        let valid_signature = fixture_hex::<ML_DSA_65_SIGNATURE_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-sigver-33-signature.hex"
        ));
        assert_eq!(
            ml_dsa_65_verify(
                &valid_public,
                &valid_context,
                &valid_message,
                &valid_signature
            ),
            Ok(())
        );

        let invalid_public = fixture_hex::<ML_DSA_65_PUBLIC_KEY_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-sigver-31-public.hex"
        ));
        let invalid_context = fixture_hex::<13>(include_str!(
            "testdata/nist-acvp-fips204-sigver-31-context.hex"
        ));
        let invalid_message = fixture_hex::<3468>(include_str!(
            "testdata/nist-acvp-fips204-sigver-31-message.hex"
        ));
        let invalid_signature = fixture_hex::<ML_DSA_65_SIGNATURE_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-sigver-31-signature.hex"
        ));
        assert_eq!(
            ml_dsa_65_verify(
                &invalid_public,
                &invalid_context,
                &invalid_message,
                &invalid_signature
            ),
            Err(MlDsaError::InvalidSignature)
        );
    }

    #[test]
    fn verifies_independently_generated_openssl_3_6_4_vector() {
        // Generated and successfully self-verified by OpenSSL 3.6.4's default
        // provider using ML-DSA-65 and the exact message below. The SPKI wrapper
        // is deliberately excluded: this API consumes the FIPS 204 public bytes.
        let public = fixture_hex::<ML_DSA_65_PUBLIC_KEY_BYTES>(include_str!(
            "testdata/openssl-3.6.4-mldsa65-public.hex"
        ));
        let signature = fixture_hex::<ML_DSA_65_SIGNATURE_BYTES>(include_str!(
            "testdata/openssl-3.6.4-mldsa65-signature.hex"
        ));
        let message = b"MRML OpenSSL 3.6.4 ML-DSA-65 differential oracle\n";
        assert_eq!(ml_dsa_65_verify(&public, b"", message, &signature), Ok(()));
    }

    #[test]
    fn accepts_zero_hint_rows_and_rejects_exact_z_bound() {
        let zero_hint_signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        let mut ctilde = [0u8; CTILDE_BYTES];
        let mut z = [[0i32; N]; L];
        let mut hints = [[false; N]; K];
        assert!(decode_signature(
            &zero_hint_signature,
            &mut ctilde,
            &mut z,
            &mut hints
        ));
        assert!(hints.iter().flatten().all(|hint| !hint));

        let mut public = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&[41u8; 32], &mut public, &mut secret).unwrap();
        let mut signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(&secret, b"", b"z bound", &[43u8; 32], &mut signature).unwrap();
        let mut boundary = [0i32; N];
        boundary[0] = GAMMA1 - BETA;
        encode_z(
            &boundary,
            &mut signature[CTILDE_BYTES..CTILDE_BYTES + POLYZ_BYTES],
        );
        assert_eq!(
            ml_dsa_65_verify(&public, b"", b"z bound", &signature),
            Err(MlDsaError::InvalidSignature)
        );
    }

    #[test]
    fn keys_and_signatures_survive_bounded_deterministic_mutation_corpus() {
        let mut public = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&[71u8; 32], &mut public, &mut secret).unwrap();
        let mut signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(
            &secret,
            b"mutation corpus",
            b"bounded payload",
            &[73u8; 32],
            &mut signature,
        )
        .unwrap();

        let mut state = 0x4d4c_4453_4136_3546u64;
        for _ in 0..128 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let signature_index = state as usize % signature.len();
            let public_index = (state >> 17) as usize % public.len();
            let mut changed_signature = signature;
            changed_signature[signature_index] ^= ((state >> 32) as u8) | 1;
            let _ = ml_dsa_65_verify(
                &public,
                b"mutation corpus",
                b"bounded payload",
                &changed_signature,
            );
            let mut changed_public = public;
            changed_public[public_index] ^= ((state >> 40) as u8) | 1;
            let _ = ml_dsa_65_verify(
                &changed_public,
                b"mutation corpus",
                b"bounded payload",
                &signature,
            );
        }

        for case in 0..16usize {
            let mut changed_secret = secret;
            changed_secret[(case * 251) % changed_secret.len()] ^= (case as u8) | 1;
            let mut output = [0u8; ML_DSA_65_SIGNATURE_BYTES];
            let _ = ml_dsa_65_sign(
                &changed_secret,
                b"mutation corpus",
                b"bounded payload",
                &[case as u8; 32],
                &mut output,
            );
        }
    }

    #[test]
    fn round_trip_and_rejects_tampering() {
        let seed = [7u8; 32];
        let randomizer = [9u8; 32];
        let mut public = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&seed, &mut public, &mut secret).unwrap();
        let mut signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(
            &secret,
            b"git",
            b"commit payload",
            &randomizer,
            &mut signature,
        )
        .unwrap();
        assert_eq!(
            ml_dsa_65_verify(&public, b"git", b"commit payload", &signature),
            Ok(())
        );
        assert_eq!(
            ml_dsa_65_verify(&public, b"git", b"changed", &signature),
            Err(MlDsaError::InvalidSignature)
        );
        signature[100] ^= 1;
        assert_eq!(
            ml_dsa_65_verify(&public, b"git", b"commit payload", &signature),
            Err(MlDsaError::InvalidSignature)
        );

        let mut corrupt_secret = secret;
        corrupt_secret[64] ^= 1;
        signature.fill(0xa5);
        assert_eq!(
            ml_dsa_65_sign(
                &corrupt_secret,
                b"git",
                b"commit payload",
                &randomizer,
                &mut signature,
            ),
            Err(MlDsaError::InvalidKey)
        );
        assert!(signature.iter().all(|byte| *byte == 0));

        let mut corrupt_t0 = secret;
        let t0_offset = 128 + (L + K) * POLYETA_BYTES;
        corrupt_t0[t0_offset] ^= 1;
        signature.fill(0xa5);
        assert_eq!(
            ml_dsa_65_sign(
                &corrupt_t0,
                b"git",
                b"commit payload",
                &randomizer,
                &mut signature,
            ),
            Err(MlDsaError::InvalidKey)
        );
        assert!(signature.iter().all(|byte| *byte == 0));

        let mut noncanonical_eta = secret;
        noncanonical_eta[128] = 0x0f;
        signature.fill(0xa5);
        assert_eq!(
            ml_dsa_65_sign(
                &noncanonical_eta,
                b"git",
                b"commit payload",
                &randomizer,
                &mut signature,
            ),
            Err(MlDsaError::InvalidKey)
        );
        assert!(signature.iter().all(|byte| *byte == 0));

        let mut short_output = [0xa5u8; 17];
        assert_eq!(
            ml_dsa_65_sign(
                &secret,
                b"git",
                b"commit payload",
                &randomizer,
                &mut short_output,
            ),
            Err(MlDsaError::BufferLength)
        );
        assert_eq!(short_output, [0u8; 17]);

        let mut context_255_signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        let context_255 = [3u8; 255];
        ml_dsa_65_sign(
            &secret,
            &context_255,
            b"boundary",
            &randomizer,
            &mut context_255_signature,
        )
        .unwrap();
        assert_eq!(
            ml_dsa_65_verify(&public, &context_255, b"boundary", &context_255_signature,),
            Ok(())
        );
        let context_256 = [3u8; 256];
        context_255_signature.fill(0xa5);
        assert_eq!(
            ml_dsa_65_sign(
                &secret,
                &context_256,
                b"boundary",
                &randomizer,
                &mut context_255_signature,
            ),
            Err(MlDsaError::ContextTooLong)
        );
        assert!(context_255_signature.iter().all(|byte| *byte == 0));

        let mut noncanonical_signature = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(
            &secret,
            b"git",
            b"commit payload",
            &randomizer,
            &mut noncanonical_signature,
        )
        .unwrap();
        let hint_start = CTILDE_BYTES + L * POLYZ_BYTES;
        noncanonical_signature[hint_start] = 9;
        noncanonical_signature[hint_start + 1] = 8;
        noncanonical_signature[hint_start + OMEGA] = 2;
        assert_eq!(
            ml_dsa_65_verify(&public, b"git", b"commit payload", &noncanonical_signature,),
            Err(MlDsaError::InvalidSignature)
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_entropy_wrappers_generate_distinct_self_verified_results() {
        let mut public_a = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret_a = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        let mut public_b = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret_b = [0u8; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen_random(&mut public_a, &mut secret_a).unwrap();
        ml_dsa_65_keygen_random(&mut public_b, &mut secret_b).unwrap();
        assert_ne!(public_a, public_b);
        assert_ne!(secret_a, secret_b);

        let mut signature_a = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        let mut signature_b = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign_randomized(
            &secret_a,
            b"mrml-runtime-random",
            b"independent entropy",
            &mut signature_a,
        )
        .unwrap();
        ml_dsa_65_sign_randomized(
            &secret_a,
            b"mrml-runtime-random",
            b"independent entropy",
            &mut signature_b,
        )
        .unwrap();
        assert_ne!(signature_a, signature_b);
        assert_eq!(
            ml_dsa_65_verify(
                &public_a,
                b"mrml-runtime-random",
                b"independent entropy",
                &signature_a,
            ),
            Ok(())
        );
        assert_eq!(
            ml_dsa_65_verify(
                &public_a,
                b"mrml-runtime-random",
                b"independent entropy",
                &signature_b,
            ),
            Ok(())
        );
        crate::zeroize::volatile_zero(&mut secret_a);
        crate::zeroize::volatile_zero(&mut secret_b);
    }
}
