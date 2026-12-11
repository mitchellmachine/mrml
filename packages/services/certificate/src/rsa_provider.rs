use crate::{
    RSA3072_SIGNATURE_BYTES, Rsa3072ProviderError, Rsa3072SigningProvider, RsaJwk, TlsKeyIdentity,
    rsa3072_key_identity,
};
use mrml_crypto::Sha256;

pub const RSA_PROVIDER_BINDING_BYTES: usize = 112 + RSA3072_SIGNATURE_BYTES;
pub const RSA_PROVIDER_REQUEST_BYTES: usize = RSA_PROVIDER_BINDING_BYTES + 72;
pub const RSA_PROVIDER_RESPONSE_BYTES: usize = 32 + RSA3072_SIGNATURE_BYTES;
const BINDING_MAGIC: &[u8; 8] = b"MRMLRSK1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RsaProviderKeyRole {
    Account = 1,
    Certificate = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RsaKeyPurpose {
    AccountJws = 1,
    CertificateCsr = 2,
    TlsCertificateVerify = 3,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RsaProviderBinding {
    pub role: RsaProviderKeyRole,
    pub object: [u8; 16],
    pub key_generation: u64,
    pub policy_generation: u64,
    pub scope_digest: [u8; 32],
    pub public_key: RsaJwk,
}

impl RsaProviderBinding {
    pub fn key_identity(&self) -> Result<TlsKeyIdentity, Rsa3072ProviderError> {
        rsa3072_key_identity(&self.public_key)
    }

    pub fn encode(&self) -> Result<[u8; RSA_PROVIDER_BINDING_BYTES], Rsa3072ProviderError> {
        if self.object == [0; 16]
            || self.key_generation == 0
            || self.policy_generation == 0
            || self.scope_digest == [0; 32]
        {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        let mut out = [0; RSA_PROVIDER_BINDING_BYTES];
        out[..8].copy_from_slice(BINDING_MAGIC);
        out[8] = self.role as u8;
        out[16..32].copy_from_slice(&self.object);
        out[32..40].copy_from_slice(&self.key_generation.to_be_bytes());
        out[40..48].copy_from_slice(&self.policy_generation.to_be_bytes());
        out[48..80].copy_from_slice(&self.scope_digest);
        out[80..112].copy_from_slice(&self.key_identity()?.0);
        out[112..].copy_from_slice(self.public_key.modulus());
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, Rsa3072ProviderError> {
        let input: &[u8; RSA_PROVIDER_BINDING_BYTES] = input
            .try_into()
            .map_err(|_| Rsa3072ProviderError::Unavailable)?;
        let role = match input[8] {
            1 => RsaProviderKeyRole::Account,
            2 => RsaProviderKeyRole::Certificate,
            _ => return Err(Rsa3072ProviderError::Unavailable),
        };
        let value = Self {
            role,
            object: input[16..32]
                .try_into()
                .map_err(|_| Rsa3072ProviderError::Unavailable)?,
            key_generation: u64::from_be_bytes(
                input[32..40]
                    .try_into()
                    .map_err(|_| Rsa3072ProviderError::Unavailable)?,
            ),
            policy_generation: u64::from_be_bytes(
                input[40..48]
                    .try_into()
                    .map_err(|_| Rsa3072ProviderError::Unavailable)?,
            ),
            scope_digest: input[48..80]
                .try_into()
                .map_err(|_| Rsa3072ProviderError::Unavailable)?,
            public_key: RsaJwk::from_components(&input[112..], &[1, 0, 1])
                .map_err(|_| Rsa3072ProviderError::Unavailable)?,
        };
        if value.encode()? != *input {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        Ok(value)
    }
}

pub struct RsaProviderRequest {
    pub binding: RsaProviderBinding,
    pub purpose: RsaKeyPurpose,
    pub nonce: [u8; 32],
    pub digest: [u8; 32],
}

impl RsaProviderRequest {
    pub fn encode(&self) -> Result<[u8; RSA_PROVIDER_REQUEST_BYTES], Rsa3072ProviderError> {
        if self.nonce == [0; 32]
            || !matches!(
                (self.binding.role, self.purpose),
                (RsaProviderKeyRole::Account, RsaKeyPurpose::AccountJws)
                    | (
                        RsaProviderKeyRole::Certificate,
                        RsaKeyPurpose::CertificateCsr | RsaKeyPurpose::TlsCertificateVerify
                    )
            )
        {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        let mut out = [0; RSA_PROVIDER_REQUEST_BYTES];
        out[..RSA_PROVIDER_BINDING_BYTES].copy_from_slice(&self.binding.encode()?);
        let body = &mut out[RSA_PROVIDER_BINDING_BYTES..];
        body[0] = self.purpose as u8;
        body[8..40].copy_from_slice(&self.nonce);
        body[40..].copy_from_slice(&self.digest);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, Rsa3072ProviderError> {
        let input: &[u8; RSA_PROVIDER_REQUEST_BYTES] = input
            .try_into()
            .map_err(|_| Rsa3072ProviderError::Unavailable)?;
        let (binding, body) = input.split_at(RSA_PROVIDER_BINDING_BYTES);
        let purpose = match body[0] {
            1 => RsaKeyPurpose::AccountJws,
            2 => RsaKeyPurpose::CertificateCsr,
            3 => RsaKeyPurpose::TlsCertificateVerify,
            _ => return Err(Rsa3072ProviderError::Unavailable),
        };
        let value = Self {
            binding: RsaProviderBinding::decode(binding)?,
            purpose,
            nonce: body[8..40]
                .try_into()
                .map_err(|_| Rsa3072ProviderError::Unavailable)?,
            digest: body[40..]
                .try_into()
                .map_err(|_| Rsa3072ProviderError::Unavailable)?,
        };
        if value.encode()? != *input {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        Ok(value)
    }
}

/// Call after authenticating the requesting Certd channel. The provider must
/// independently resolve the exact binding to its owner-authorized key.
pub fn dispatch_rsa_provider_signature(
    input: &[u8],
    expected: &RsaProviderBinding,
    provider: &mut impl Rsa3072SigningProvider,
    output: &mut [u8; RSA_PROVIDER_RESPONSE_BYTES],
) -> Result<(), Rsa3072ProviderError> {
    output.fill(0);
    let request = RsaProviderRequest::decode(input)?;
    if &request.binding != expected {
        return Err(Rsa3072ProviderError::Unavailable);
    }
    let mut signature = [0; RSA3072_SIGNATURE_BYTES];
    match request.purpose {
        RsaKeyPurpose::AccountJws | RsaKeyPurpose::CertificateCsr => {
            provider.sign_pkcs1_sha256(&request.digest, &mut signature)?;
        }
        RsaKeyPurpose::TlsCertificateVerify => {
            provider.sign_pss_sha256(&request.digest, &mut signature)?;
        }
    }
    output[..32].copy_from_slice(&Sha256::digest(input));
    output[32..].copy_from_slice(&signature);
    Ok(())
}

#[cfg(target_os = "linux")]
pub mod hosted;

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> RsaProviderBinding {
        RsaProviderBinding {
            role: RsaProviderKeyRole::Certificate,
            object: [1; 16],
            key_generation: 2,
            policy_generation: 3,
            scope_digest: [4; 32],
            public_key: RsaJwk::from_components(&[0xab; RSA3072_SIGNATURE_BYTES], &[1, 0, 1])
                .unwrap(),
        }
    }

    #[test]
    fn persisted_binding_rejects_a_changed_key_identity_or_reserved_field() {
        let binding = binding();
        let mut encoded = binding.encode().unwrap();
        assert!(RsaProviderBinding::decode(&encoded).unwrap() == binding);
        encoded[80] ^= 1;
        assert!(RsaProviderBinding::decode(&encoded).is_err());
        let mut encoded = binding.encode().unwrap();
        encoded[11] = 1;
        assert!(RsaProviderBinding::decode(&encoded).is_err());
    }

    #[test]
    fn provider_refuses_a_purpose_or_owner_binding_substitution_before_use() {
        struct NeverSign;
        impl Rsa3072SigningProvider for NeverSign {
            fn sign_pkcs1_sha256(
                &mut self,
                _: &[u8; 32],
                _: &mut [u8; RSA3072_SIGNATURE_BYTES],
            ) -> Result<(), Rsa3072ProviderError> {
                panic!("substituted RSA request reached provider")
            }
            fn sign_pss_sha256(
                &mut self,
                _: &[u8; 32],
                _: &mut [u8; RSA3072_SIGNATURE_BYTES],
            ) -> Result<(), Rsa3072ProviderError> {
                panic!("substituted RSA request reached provider")
            }
        }
        let mut request = RsaProviderRequest {
            binding: binding(),
            purpose: RsaKeyPurpose::AccountJws,
            nonce: [6; 32],
            digest: [7; 32],
        };
        assert!(request.encode().is_err());
        request.purpose = RsaKeyPurpose::TlsCertificateVerify;
        let mut expected = request.binding;
        expected.policy_generation += 1;
        let mut response = [0xff; RSA_PROVIDER_RESPONSE_BYTES];
        assert!(
            dispatch_rsa_provider_signature(
                &request.encode().unwrap(),
                &expected,
                &mut NeverSign,
                &mut response,
            )
            .is_err()
        );
        assert_eq!(response, [0; RSA_PROVIDER_RESPONSE_BYTES]);
    }
}
