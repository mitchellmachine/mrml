//! Allocation-free ML-DSA-87 (FIPS 204).
//!
//! Use the randomized runtime entry points where available. Seed expansion
//! alone does not provide entropy, and secret erasure is best-effort.
//! Signing keeps the standard rejection retry count, which can vary.
//! Fixed-access source paths do not establish resistance to compiler,
//! timing, power, electromagnetic, or other side channels.
const K: usize = 8;
const L: usize = 7;
const ETA: i32 = 2;
const ETA_BITS: usize = 3;
const ETA_REJECTION_LIMIT: u8 = 15;
const TAU: usize = 60;
const BETA: i32 = 120;
const OMEGA: usize = 75;
const CTILDE_BYTES: usize = 64;

use super::ml_dsa::MlDsaError;

#[path = "ml_dsa_core.rs"]
mod implementation;

pub use implementation::{
    PUBLIC_KEY_BYTES as ML_DSA_87_PUBLIC_KEY_BYTES, SECRET_KEY_BYTES as ML_DSA_87_SECRET_KEY_BYTES,
    SIGNATURE_BYTES as ML_DSA_87_SIGNATURE_BYTES, keygen as ml_dsa_87_keygen,
    sign as ml_dsa_87_sign, verify as ml_dsa_87_verify,
};
#[cfg(feature = "runtime")]
pub use implementation::{
    keygen_random as ml_dsa_87_keygen_random, sign_randomized as ml_dsa_87_sign_randomized,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha256;

    fn hex<const N: usize>(value: &str) -> [u8; N] {
        let mut digits = value.bytes().filter(|byte| !byte.is_ascii_whitespace());
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex fixture byte"),
        };
        let output = core::array::from_fn(|_| {
            (digit(digits.next().unwrap()) << 4) | digit(digits.next().unwrap())
        });
        assert!(digits.next().is_none());
        output
    }

    #[test]
    fn nist_acvp_fips204_mldsa87_keygen_case_51() {
        // NIST ACVP-Server 975de31eb83d87039ec88934fdc47d8c312b892d.
        let seed = hex("A16F5B0796703E2D1A0140A35CBF36EFABE70E752BA59B6A9A0E9C4B05302F73");
        assert_eq!(ML_DSA_87_PUBLIC_KEY_BYTES, 2592);
        assert_eq!(ML_DSA_87_SECRET_KEY_BYTES, 4896);
        assert_eq!(ML_DSA_87_SIGNATURE_BYTES, 4627);
        let mut public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
        let mut secret = [0; ML_DSA_87_SECRET_KEY_BYTES];
        ml_dsa_87_keygen(&seed, &mut public, &mut secret).unwrap();
        assert_eq!(
            Sha256::digest(&public),
            hex("33F49649F05EC2FC3B050007B18ADE043BBC8D1C0DED03A269D540486DAAA5F4")
        );
        assert_eq!(
            Sha256::digest(&secret),
            hex("C64E15742F27D7D8E2832F7D55A5C014F2C9536082F3A3181CFC6246908DD649")
        );
    }

    #[test]
    fn nist_acvp_fips204_mldsa87_hedged_siggen_case_251() {
        // NIST ACVP-Server 975de31eb83d87039ec88934fdc47d8c312b892d,
        // external pure signing with nonzero randomizer. Public test key only.
        let secret = hex::<ML_DSA_87_SECRET_KEY_BYTES>(include_str!(
            "testdata/nist-acvp-fips204-siggen-251-secret.hex"
        ));
        let context = hex::<196>(concat!(
            "2CB627B19CA0E1BD5D14009EFA1AB797FE8D4D03D5AF64924DFD89128E8591B77",
            "4FE3953AF279493046ADFD9E416AE6F5A864220407F9C660AD6D83134E6273DE",
            "EE4B4A88A111D41AE8E8272166E68262FBDF8B6C27F9B29A6C365CC69432187D",
            "DF6484C3DDD2C533D059FDCA9422A6FA34274556E04333631F285B6645A474D6",
            "B2CB541DE0B68A31367BBF6B5CD1B2B7ACA27B1918CB392372758A6813FBAF8",
            "FC55A9C46EA53ACBF305E222976B5D8A9806F61F5344A315F024E618D75CA9F",
            "589526213"
        ));
        let randomizer = hex("6A9C60E831D1277CB6D6031F9C1729064501942F7552C9B0E547F7BD8F890B9E");
        let mut signature = [0; ML_DSA_87_SIGNATURE_BYTES];
        ml_dsa_87_sign(&secret, &context, &[0x0f], &randomizer, &mut signature).unwrap();
        assert_eq!(
            Sha256::digest(&signature),
            hex("568E83E72AB6E2201820363BD3BC8A0B504BF6E5CE524A771418EA1FD8C8DAEF")
        );
    }

    #[test]
    fn binds_message_context_and_parameter_set_and_rejects_malformed_inputs() {
        let mut public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
        let mut secret = [0; ML_DSA_87_SECRET_KEY_BYTES];
        let mut signature = [0; ML_DSA_87_SIGNATURE_BYTES];
        let ctx = [3; 255];
        let msg = b"MRML ML-DSA-87 fixture";
        ml_dsa_87_keygen(&[7; 32], &mut public, &mut secret).unwrap();
        ml_dsa_87_sign(&secret, &ctx, msg, &[9; 32], &mut signature).unwrap();
        assert_eq!(ml_dsa_87_verify(&public, &ctx, msg, &signature), Ok(()));
        assert!(ml_dsa_87_verify(&public, &ctx[..254], msg, &signature).is_err());
        assert!(ml_dsa_87_verify(&public, &ctx, b"different", &signature).is_err());
        assert!(ml_dsa_87_verify(&public[..2591], &ctx, msg, &signature).is_err());
        assert!(ml_dsa_87_verify(&public, &ctx, msg, &signature[..4626]).is_err());
        assert!(crate::ml_dsa_65_verify(&public, &ctx, msg, &signature).is_err());
        let mut malformed = signature;
        malformed[CTILDE_BYTES + L * 640 + OMEGA] = (OMEGA + 1) as u8;
        assert!(ml_dsa_87_verify(&public, &ctx, msg, &malformed).is_err());
        let mut oversized = [0xa5; ML_DSA_87_SIGNATURE_BYTES];
        assert_eq!(
            ml_dsa_87_sign(&secret, &[0; 256], msg, &[9; 32], &mut oversized),
            Err(MlDsaError::ContextTooLong)
        );
        assert_eq!(oversized, [0; ML_DSA_87_SIGNATURE_BYTES]);
        // The first three bits encode s1[0][0]; 7 is not canonical for eta = 2.
        secret[128] |= 7;
        signature.fill(0xa5);
        assert_eq!(
            ml_dsa_87_sign(&secret, &ctx, msg, &[9; 32], &mut signature),
            Err(MlDsaError::InvalidKey)
        );
        assert_eq!(signature, [0; ML_DSA_87_SIGNATURE_BYTES]);
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn entropy_failure_is_not_a_deterministic_fallback() {
        let mut public = [0xa5; ML_DSA_87_PUBLIC_KEY_BYTES];
        let mut secret = [0xa5; ML_DSA_87_SECRET_KEY_BYTES];
        let mut signature = [0xa5; ML_DSA_87_SIGNATURE_BYTES];
        let fail = |output: &mut [u8; 32]| {
            output[..13].fill(0x55);
            false
        };
        assert_eq!(
            implementation::keygen_using(&mut public, &mut secret, fail),
            Err(MlDsaError::Random)
        );
        assert_eq!(public, [0; ML_DSA_87_PUBLIC_KEY_BYTES]);
        assert_eq!(secret, [0; ML_DSA_87_SECRET_KEY_BYTES]);
        assert_eq!(
            implementation::sign_using(&secret, b"", b"", &mut signature, fail),
            Err(MlDsaError::Random)
        );
        assert_eq!(signature, [0; ML_DSA_87_SIGNATURE_BYTES]);
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_wrappers_generate_and_use_independent_entropy() {
        let mut public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
        let mut secret = [0; ML_DSA_87_SECRET_KEY_BYTES];
        ml_dsa_87_keygen_random(&mut public, &mut secret).unwrap();
        let mut second_public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
        let mut second_secret = [0; ML_DSA_87_SECRET_KEY_BYTES];
        ml_dsa_87_keygen_random(&mut second_public, &mut second_secret).unwrap();
        assert_ne!(public, second_public);
        let mut first = [0; ML_DSA_87_SIGNATURE_BYTES];
        let mut second = [0; ML_DSA_87_SIGNATURE_BYTES];
        for output in [&mut first, &mut second] {
            ml_dsa_87_sign_randomized(&secret, b"runtime", b"test", output).unwrap();
            ml_dsa_87_verify(&public, b"runtime", b"test", output).unwrap();
        }
        assert_ne!(first, second);
        assert!(ml_dsa_87_verify(&second_public, b"runtime", b"test", &first).is_err());
    }
}
