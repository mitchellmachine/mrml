use crate::{
    ApprovedTls13CertificateVerify, RSA3072_SIGNATURE_BYTES, TlsCertificateSigningKey, TlsSigningRoute,
};
use mrml_runtime::SpinMutex;
use mrml_tls::{TlsError, TlsServerSigningKey, RSA_PSS_RSAE_SHA256, MAX_TLS13_SIGNATURE_BYTES};

/// Hosted adapter from the shared generation-bound certificate-key role to the
/// first-party TLS stack. The TLS server receives no key bytes and can request
/// only the fixed TLS 1.3 server CertificateVerify purpose.
pub struct IdentityTlsSigningAdapter<K> {
    route: TlsSigningRoute,
    key: SpinMutex<K>,
}

impl<K> IdentityTlsSigningAdapter<K> {
    pub const fn new(route: TlsSigningRoute, key: K) -> Self {
        Self {
            route,
            key: SpinMutex::new(key),
        }
    }
}

impl<K: TlsCertificateSigningKey + Send> TlsServerSigningKey for IdentityTlsSigningAdapter<K> {
    fn signature_scheme(&self) -> u16 {
        RSA_PSS_RSAE_SHA256
    }

    fn sign_certificate_verify_transcript(
        &self,
        transcript_digest: &[u8; 32],
        output: &mut [u8; MAX_TLS13_SIGNATURE_BYTES],
    ) -> Result<usize, TlsError> {
        let approved = ApprovedTls13CertificateVerify::new(*transcript_digest, self.route);
        let signature = (&mut output[..RSA3072_SIGNATURE_BYTES])
            .try_into()
            .map_err(|_| TlsError::AuthenticationFailed)?;
        self.key.lock().sign_tls13_certificate_verify(&approved, signature)
            .map_err(|_| TlsError::AuthenticationFailed)?;
        Ok(RSA3072_SIGNATURE_BYTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IdentityError, TlsIdentityId, TlsKeyIdentity};

    struct Key {
        expected: TlsSigningRoute,
    }
    impl TlsCertificateSigningKey for Key {
        fn describe_public_key(
            &mut self,
            _: TlsSigningRoute,
            _: &mut [u8],
        ) -> Result<usize, IdentityError> {
            Err(IdentityError::InvalidState)
        }
        fn sign_tls13_certificate_verify(
            &mut self,
            approved: &ApprovedTls13CertificateVerify,
            output: &mut [u8; RSA3072_SIGNATURE_BYTES],
        ) -> Result<(), IdentityError> {
            if approved.identity != self.expected.identity
                || approved.identity_generation != self.expected.identity_generation
                || approved.key_identity != self.expected.key_identity
                || approved.route_generation != self.expected.route_generation
            {
                return Err(IdentityError::ReceiptMismatch);
            }
            output.fill(1);
            Ok(())
        }
    }

    #[test]
    fn binds_tls_context_to_exact_use_only_rsa_route() {
        let route = TlsSigningRoute {
            identity: TlsIdentityId([1; 16]),
            identity_generation: 4,
            key_identity: TlsKeyIdentity([2; 32]),
            route_generation: 7,
            capability_id: [3; 16],
        };
        let adapter = IdentityTlsSigningAdapter::new(route, Key { expected: route });
        let mut output = [0; MAX_TLS13_SIGNATURE_BYTES];
        let written = adapter
            .sign_certificate_verify_transcript(&[9; 32], &mut output)
            .unwrap();
        assert_eq!(adapter.signature_scheme(), RSA_PSS_RSAE_SHA256);
        assert_eq!(written, RSA3072_SIGNATURE_BYTES);
        assert_eq!(&output[..written], &[1; RSA3072_SIGNATURE_BYTES]);
    }
}
