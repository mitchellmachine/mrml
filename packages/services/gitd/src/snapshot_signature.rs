//! Verify a detached Gitd snapshot signature against caller-pinned public bytes.

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn verify_snapshot_statement(statement: &[u8], public_key: &[u8], signature: &[u8]) -> Result<()> {
    use mrml_openpgp::{
        DigestAlgorithmSet, MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES,
        VerificationPolicyV6, parse_public_key_v6_ascii, verify_detached_v6_ascii,
    };
    let mut scratch = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES.max(MAX_OPENPGP_SIGNATURE_BYTES)];
    let key = parse_public_key_v6_ascii(public_key, &mut scratch)
        .map_err(|_| "invalid pinned mirror signing key")?;
    verify_detached_v6_ascii(
        &key,
        statement,
        signature,
        &VerificationPolicyV6 {
            expected_primary_fingerprint: key.fingerprint(),
            allowed_digests: DigestAlgorithmSet::SHA256_AND_SHA512,
            validation_time: Some(mrml_runtime::unix_time_seconds().ok_or("clock unavailable")?),
            key_not_after: None,
            key_revoked: false,
            enforce_signature_expiration: true,
        },
        &mut scratch,
    )
    .map(|_| ())
    .map_err(|_| "mirror snapshot signature verification failed".into())
}
