use crate::{
    RSA3072_SIGNATURE_BYTES, RsaTlsAlpnSigningKey, TemporaryRsa3072SigningProvider,
};
use mrml_acme::{
    ACME_TLS_ALPN_PROTOCOL, AcmeIdentifier, ChallengeKind, ChallengePublicationRequest,
};
use mrml_runtime::{NetError, SpinMutex, TcpListener};
use mrml_tls::{
    MAX_TLS13_SIGNATURE_BYTES, RSA_PSS_RSAE_SHA256, TlsError,
    TlsServerConfig, TlsServerSigningKey, TlsServerStream,
};

pub const TLS_ALPN01_READ_TIMEOUT_MILLIS: u64 = 2_000;
pub const TLS_ALPN01_WRITE_TIMEOUT_MILLIS: u64 = 2_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedTlsAlpn01Error {
    InvalidChallenge,
    NotActive,
    Expired,
    Network(NetError),
    Tls(TlsError),
}

struct TemporaryRsaSigningAdapter<P: TemporaryRsa3072SigningProvider> {
    key: SpinMutex<RsaTlsAlpnSigningKey<P>>,
}

impl<P: TemporaryRsa3072SigningProvider> TlsServerSigningKey for TemporaryRsaSigningAdapter<P> {
    fn signature_scheme(&self) -> u16 {
        RSA_PSS_RSAE_SHA256
    }

    fn sign_certificate_verify_transcript(
        &self,
        transcript_digest: &[u8; 32],
        output: &mut [u8; MAX_TLS13_SIGNATURE_BYTES],
    ) -> Result<usize, TlsError> {
        let signature = (&mut output[..RSA3072_SIGNATURE_BYTES])
            .try_into()
            .map_err(|_| TlsError::AuthenticationFailed)?;
        self.key
            .lock()
            .sign_certificate_verify(transcript_digest, signature)
            .map_err(|_| TlsError::AuthenticationFailed)?;
        Ok(RSA3072_SIGNATURE_BYTES)
    }
}

impl<P: TemporaryRsa3072SigningProvider> Drop for TemporaryRsaSigningAdapter<P> {
    fn drop(&mut self) {
        self.key.lock().retire();
    }
}

pub struct HostedTlsAlpn01Challenge {
    request: ChallengePublicationRequest,
    config: TlsServerConfig,
}

impl HostedTlsAlpn01Challenge {
    pub fn new_rsa<P: TemporaryRsa3072SigningProvider + 'static>(
        request: ChallengePublicationRequest,
        certificate_der: &[u8],
        key: RsaTlsAlpnSigningKey<P>,
    ) -> Result<Self, HostedTlsAlpn01Error> {
        let adapter = TemporaryRsaSigningAdapter {
            key: SpinMutex::new(key),
        };
        {
            let key = adapter.key.lock();
            if !key.matches_challenge(&request)
                || mrml_tls::Certificate::parse(certificate_der)
                    .and_then(|certificate| {
                        certificate.require_exact_rsa3072_public_key(key.modulus())
                    })
                    .is_err()
            {
                return Err(HostedTlsAlpn01Error::InvalidChallenge);
            }
        }
        let config = Self::prepare_config(&request, certificate_der)?.with_signing_key(adapter);
        Ok(Self { request, config })
    }

    fn prepare_config(
        request: &ChallengePublicationRequest,
        certificate_der: &[u8],
    ) -> Result<TlsServerConfig, HostedTlsAlpn01Error> {
        let AcmeIdentifier::Dns(identifier) = request.identifier else {
            return Err(HostedTlsAlpn01Error::InvalidChallenge);
        };
        if request.kind != ChallengeKind::TlsAlpn01
            || request.identifier.is_wildcard()
            || certificate_der.is_empty()
        {
            return Err(HostedTlsAlpn01Error::InvalidChallenge);
        }
        if mrml_tls::Certificate::parse(certificate_der)
            .and_then(|certificate| {
                certificate
                    .require_tls_alpn01(identifier.as_str(), &request.key_authorization_digest)
            })
            .is_err()
        {
            return Err(HostedTlsAlpn01Error::InvalidChallenge);
        }
        let protocol = core::str::from_utf8(ACME_TLS_ALPN_PROTOCOL)
            .map_err(|_| HostedTlsAlpn01Error::InvalidChallenge)?;
        TlsServerConfig::from_der_chain(&[certificate_der])
            .and_then(|config| config.require_server_name(identifier.as_str()))
            .and_then(|config| config.with_protocols(&[protocol]))
            .map_err(HostedTlsAlpn01Error::Tls)
    }

    pub fn serve_one(
        &self,
        listener: &TcpListener,
        now_unix: u64,
    ) -> Result<(), HostedTlsAlpn01Error> {
        if now_unix < self.request.not_before_unix {
            return Err(HostedTlsAlpn01Error::NotActive);
        }
        if now_unix >= self.request.expires_unix {
            return Err(HostedTlsAlpn01Error::Expired);
        }
        let stream = listener.accept().map_err(HostedTlsAlpn01Error::Network)?;
        stream
            .set_read_timeout_millis(TLS_ALPN01_READ_TIMEOUT_MILLIS)
            .map_err(HostedTlsAlpn01Error::Network)?;
        stream
            .set_write_timeout_millis(TLS_ALPN01_WRITE_TIMEOUT_MILLIS)
            .map_err(HostedTlsAlpn01Error::Network)?;
        let tls =
            TlsServerStream::accept(stream, &self.config).map_err(HostedTlsAlpn01Error::Tls)?;
        if tls.negotiated_protocol() != core::str::from_utf8(ACME_TLS_ALPN_PROTOCOL).ok() {
            return Err(HostedTlsAlpn01Error::InvalidChallenge);
        }
        Ok(())
    }

    pub const fn challenge_generation(&self) -> u64 {
        self.request.challenge_generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Rsa3072ProviderError, Rsa3072SigningProvider, RsaJwk};
    use core::sync::atomic::{AtomicBool, Ordering};
    use mrml_acme::{AcmeUrl, ChallengeLifecycle, ChallengeToken, DnsIdentifier, JwkThumbprint};
    use mrml_runtime::Shared;

    struct Key(Shared<AtomicBool>);

    impl Rsa3072SigningProvider for Key {
        fn sign_pkcs1_sha256(
            &mut self,
            _: &[u8; 32],
            _: &mut [u8; RSA3072_SIGNATURE_BYTES],
        ) -> Result<(), Rsa3072ProviderError> {
            Err(Rsa3072ProviderError::Unavailable)
        }

        fn sign_pss_sha256(
            &mut self,
            _: &[u8; 32],
            _: &mut [u8; RSA3072_SIGNATURE_BYTES],
        ) -> Result<(), Rsa3072ProviderError> {
            Err(Rsa3072ProviderError::Unavailable)
        }
    }

    impl TemporaryRsa3072SigningProvider for Key {
        fn retire(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn request() -> ChallengePublicationRequest {
        ChallengeLifecycle::new(
            4,
            &AcmeUrl::parse("https://ca.example/order/1", false).unwrap(),
            &AcmeUrl::parse("https://ca.example/authz/1", false).unwrap(),
            mrml_acme::AcmeIdentifier::Dns(DnsIdentifier::parse("git.example", false).unwrap()),
            ChallengeKind::TlsAlpn01,
            ChallengeToken::parse("tls-token").unwrap(),
            JwkThumbprint([3; 32]),
            10,
            20,
            1,
        )
        .unwrap()
        .request
    }

    #[test]
    fn failed_activation_retires_temporary_key() {
        let request = request();
        let retired = Shared::new(AtomicBool::new(false));
        let public = RsaJwk::from_components(&[0xa5; RSA3072_SIGNATURE_BYTES], &[1, 0, 1]).unwrap();
        let key = RsaTlsAlpnSigningKey::new(
            public,
            Key(retired.clone()),
            request.challenge_generation,
            1,
            request.key_authorization_digest,
        )
        .unwrap();
        assert!(matches!(
            HostedTlsAlpn01Challenge::new_rsa(request, &[0x30, 0x00], key),
            Err(HostedTlsAlpn01Error::InvalidChallenge)
        ));
        assert!(retired.load(Ordering::SeqCst));
    }
}
