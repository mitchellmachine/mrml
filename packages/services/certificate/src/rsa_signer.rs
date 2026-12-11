use crate::certd_identifier_set::configured_csr_binding;
use crate::{ApprovedTls13CertificateVerify, IdentityError, TlsKeyIdentity, TlsSigningRoute};
use mrml_acme::{
    AcmeJwsAlgorithm, AcmeJwsSignature, AcmeJwsSigner, ApprovedAcmeJwsDigest, ApprovedCsrDigest,
    ApprovedTlsAlpnCertificateDigest, CsrError, DnsIdentifier, JoseError, RsaJwk, RsaPkcs10Signer,
    RsaTlsAlpnCertificateSigner, TlsAlpnError, write_rsa_pkcs10_csr,
};
use mrml_crypto::{Sha256, rsa_pkcs1_sha256_verify_digest};

pub const RSA3072_SIGNATURE_BYTES: usize = 384;
const PUBLIC_EXPONENT: &[u8] = &[1, 0, 1];

pub fn rsa3072_key_identity(public: &RsaJwk) -> Result<TlsKeyIdentity, Rsa3072ProviderError> {
    let (exponent, start) = public.exponent();
    if public.modulus().len() != RSA3072_SIGNATURE_BYTES || &exponent[start..] != PUBLIC_EXPONENT {
        return Err(Rsa3072ProviderError::Unavailable);
    }
    let mut identity = Sha256::new();
    identity.update(b"mrml-tls-rsa3072-key-identity-v1\0");
    identity.update(public.modulus());
    identity.update(PUBLIC_EXPONENT);
    Ok(TlsKeyIdentity(identity.finalize()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rsa3072ProviderError {
    Unavailable,
}

/// An owner-bound, use-only RSA-3072 key. The provider performs the private
/// operation and selects fresh randomness for PSS with a 32-byte salt.
pub trait Rsa3072SigningProvider {
    fn sign_pkcs1_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError>;

    fn sign_pss_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError>;
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub trait TemporaryRsa3072SigningProvider: Rsa3072SigningProvider + Send {
    /// Destroy the temporary provider key or revoke its use-only handle.
    fn retire(&mut self);
}

struct BoundRsaKey<P> {
    public: RsaJwk,
    provider: P,
}

impl<P: Rsa3072SigningProvider> BoundRsaKey<P> {
    fn new(public: RsaJwk, provider: P) -> Result<Self, Rsa3072ProviderError> {
        rsa3072_key_identity(&public)?;
        Ok(Self { public, provider })
    }

    fn sign_pkcs1(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8],
    ) -> Result<(), Rsa3072ProviderError> {
        let signature: &mut [u8; RSA3072_SIGNATURE_BYTES] = signature
            .try_into()
            .map_err(|_| Rsa3072ProviderError::Unavailable)?;
        self.provider.sign_pkcs1_sha256(digest, &mut *signature)?;
        rsa_pkcs1_sha256_verify_digest(self.public.modulus(), PUBLIC_EXPONENT, digest, signature)
            .map_err(|_| Rsa3072ProviderError::Unavailable)
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn sign_pss(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        self.provider.sign_pss_sha256(digest, signature)?;
        mrml_crypto::rsa_pss_sha256_verify_digest(
            self.public.modulus(),
            PUBLIC_EXPONENT,
            digest,
            signature,
        )
        .map_err(|_| Rsa3072ProviderError::Unavailable)
    }
}

pub struct AccountRsaSigningKey<P> {
    key: BoundRsaKey<P>,
    directory_generation: u64,
    account_generation: u64,
}

impl<P: Rsa3072SigningProvider> AccountRsaSigningKey<P> {
    pub fn new(
        public: RsaJwk,
        provider: P,
        directory_generation: u64,
        account_generation: u64,
    ) -> Result<Self, Rsa3072ProviderError> {
        if directory_generation == 0 {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        Ok(Self {
            key: BoundRsaKey::new(public, provider)?,
            directory_generation,
            account_generation,
        })
    }

    pub fn public_jwk(&self) -> &RsaJwk {
        &self.key.public
    }

    pub const fn account_generation(&self) -> u64 {
        self.account_generation
    }

    pub fn authorize_generation(&mut self, directory_generation: u64, account_generation: u64) {
        self.directory_generation = directory_generation;
        self.account_generation = account_generation;
    }
}

impl<P: Rsa3072SigningProvider> AcmeJwsSigner for AccountRsaSigningKey<P> {
    fn jws_algorithm(&self) -> AcmeJwsAlgorithm {
        AcmeJwsAlgorithm::Rs256
    }

    fn sign_acme_jws(
        &mut self,
        approved: &ApprovedAcmeJwsDigest,
    ) -> Result<AcmeJwsSignature, JoseError> {
        if approved.algorithm() != self.jws_algorithm()
            || approved.directory_generation != self.directory_generation
            || approved.account_generation != self.account_generation
        {
            return Err(JoseError::SigningUnavailable);
        }
        let mut signature = [0; RSA3072_SIGNATURE_BYTES];
        self.key
            .sign_pkcs1(approved.digest(), &mut signature)
            .map_err(|_| JoseError::SigningUnavailable)?;
        AcmeJwsSignature::from_rs256(&signature)
    }
}

pub struct CertificateRsaSigningKey<P> {
    key: BoundRsaKey<P>,
    route: TlsSigningRoute,
    key_generation: u64,
    policy_generation: u64,
    identifier_set_digest: [u8; 32],
}

impl<P: Rsa3072SigningProvider> CertificateRsaSigningKey<P> {
    pub fn new(
        public: RsaJwk,
        provider: P,
        mut route: TlsSigningRoute,
        key_generation: u64,
        policy_generation: u64,
        identifier_set_digest: [u8; 32],
    ) -> Result<Self, Rsa3072ProviderError> {
        if key_generation == 0 || policy_generation == 0 || identifier_set_digest == [0; 32] {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        let key = BoundRsaKey::new(public, provider)?;
        route.key_identity = rsa3072_key_identity(&key.public)?;
        Ok(Self {
            key,
            route,
            key_generation,
            policy_generation,
            identifier_set_digest,
        })
    }

    pub fn route(&self) -> TlsSigningRoute {
        self.route
    }

    pub const fn key_generation(&self) -> u64 {
        self.key_generation
    }

    pub fn public_jwk(&self) -> &RsaJwk {
        &self.key.public
    }

    pub fn write_configured_dns_csr<'a>(
        &mut self,
        identifiers: &[DnsIdentifier],
        wildcard_authorized: bool,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], CsrError> {
        let csr_binding = configured_csr_binding(identifiers, self.identifier_set_digest)?;
        let mut signer = ConfiguredCsrSigner {
            key: &mut self.key,
            key_generation: self.key_generation,
            policy_generation: self.policy_generation,
            csr_binding,
        };
        let public = signer.key.public;
        write_rsa_pkcs10_csr(
            &public,
            identifiers,
            wildcard_authorized,
            self.key_generation,
            self.policy_generation,
            &mut signer,
            output,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn sign_tls13_certificate_verify(
        &mut self,
        approved: &ApprovedTls13CertificateVerify,
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), IdentityError> {
        if approved.identity != self.route.identity
            || approved.identity_generation != self.route.identity_generation
            || approved.key_identity != self.route.key_identity
            || approved.route_generation != self.route.route_generation
        {
            return Err(IdentityError::ReceiptMismatch);
        }
        self.key
            .sign_pss(approved.digest(), signature)
            .map_err(|_| IdentityError::SigningUnavailable)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl<P: Rsa3072SigningProvider> crate::TlsCertificateSigningKey for CertificateRsaSigningKey<P> {
    fn describe_public_key(
        &mut self,
        route: TlsSigningRoute,
        output: &mut [u8],
    ) -> Result<usize, IdentityError> {
        if route != self.route {
            return Err(IdentityError::ReceiptMismatch);
        }
        let public = self.public_jwk().modulus();
        output.get_mut(..public.len())
            .ok_or(IdentityError::OutputTooSmall)?
            .copy_from_slice(public);
        Ok(public.len())
    }

    fn sign_tls13_certificate_verify(
        &mut self,
        approved: &ApprovedTls13CertificateVerify,
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), IdentityError> {
        Self::sign_tls13_certificate_verify(self, approved, signature)
    }
}

struct ConfiguredCsrSigner<'a, P> {
    key: &'a mut BoundRsaKey<P>,
    key_generation: u64,
    policy_generation: u64,
    csr_binding: [u8; 32],
}

impl<P: Rsa3072SigningProvider> RsaPkcs10Signer for ConfiguredCsrSigner<'_, P> {
    fn sign_rsa_pkcs10(
        &mut self,
        approved: &ApprovedCsrDigest,
        signature: &mut [u8],
    ) -> Result<(), CsrError> {
        if approved.key_generation != self.key_generation
            || approved.policy_generation != self.policy_generation
            || approved.identifier_set_digest != self.csr_binding
        {
            return Err(CsrError::SigningUnavailable);
        }
        self.key
            .sign_pkcs1(approved.digest(), signature)
            .map_err(|_| CsrError::SigningUnavailable)
    }
}

pub struct RsaTlsAlpnSigningKey<P> {
    key: BoundRsaKey<P>,
    challenge_generation: u64,
    key_generation: u64,
    key_authorization_digest: [u8; 32],
}

impl<P: Rsa3072SigningProvider> RsaTlsAlpnSigningKey<P> {
    pub fn new(
        public: RsaJwk,
        provider: P,
        challenge_generation: u64,
        key_generation: u64,
        key_authorization_digest: [u8; 32],
    ) -> Result<Self, Rsa3072ProviderError> {
        if challenge_generation == 0 || key_generation == 0 || key_authorization_digest == [0; 32] {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        Ok(Self {
            key: BoundRsaKey::new(public, provider)?,
            challenge_generation,
            key_generation,
            key_authorization_digest,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl<P: TemporaryRsa3072SigningProvider> RsaTlsAlpnSigningKey<P> {
    pub(crate) fn matches_challenge(
        &self,
        request: &mrml_acme::ChallengePublicationRequest,
    ) -> bool {
        request.challenge_generation == self.challenge_generation
            && request.key_authorization_digest == self.key_authorization_digest
    }

    pub(crate) fn modulus(&self) -> &[u8] {
        self.key.public.modulus()
    }

    pub(crate) fn sign_certificate_verify(
        &mut self,
        transcript_digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        let digest = ApprovedTls13CertificateVerify::context_digest(transcript_digest);
        self.key.sign_pss(&digest, signature)
    }

    pub(crate) fn retire(&mut self) {
        self.key.provider.retire();
    }
}

impl<P: Rsa3072SigningProvider> RsaTlsAlpnCertificateSigner for RsaTlsAlpnSigningKey<P> {
    fn sign_rsa_tls_alpn_certificate(
        &mut self,
        approved: &ApprovedTlsAlpnCertificateDigest,
        signature: &mut [u8],
    ) -> Result<(), TlsAlpnError> {
        if approved.challenge_generation != self.challenge_generation
            || approved.key_generation != self.key_generation
            || approved.key_authorization_digest != self.key_authorization_digest
        {
            return Err(TlsAlpnError::SigningUnavailable);
        }
        self.key
            .sign_pkcs1(approved.digest(), signature)
            .map_err(|_| TlsAlpnError::SigningUnavailable)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
pub(crate) mod tests;
