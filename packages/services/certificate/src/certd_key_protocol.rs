use crate::{
    ExpectedCertificateKey, RSA3072_SIGNATURE_BYTES, RsaJwk, TlsKeyIdentity, rsa3072_key_identity,
};
use mrml_acme::{AccountJwk, JoseError, JwkThumbprint};

pub const CERTD_ACCOUNT_KEY_REQUEST_BYTES: usize = 32;
pub const CERTD_TLS_KEY_REQUEST_BYTES: usize = 64;
pub const MAX_CERTD_PUBLIC_KEY_BYTES: usize = RSA3072_SIGNATURE_BYTES;
pub const MAX_CERTD_TLS_KEY_RESPONSE_BYTES: usize = MAX_CERTD_PUBLIC_KEY_BYTES + 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CertdPublicKey {
    Rsa3072(RsaJwk),
}

impl<'a> From<&'a CertdPublicKey> for AccountJwk<'a> {
    fn from(key: &'a CertdPublicKey) -> Self {
        match key {
            CertdPublicKey::Rsa3072(key) => key.into(),
        }
    }
}

impl From<CertdPublicKey> for ExpectedCertificateKey {
    fn from(key: CertdPublicKey) -> Self {
        match key {
            CertdPublicKey::Rsa3072(key) => Self::Rsa3072(key),
        }
    }
}

impl CertdPublicKey {
    pub fn thumbprint(&self) -> Result<JwkThumbprint, JoseError> {
        AccountJwk::from(self).thumbprint()
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertdKeyProtocolError> {
        let error = CertdKeyProtocolError::InvalidPublicKey;
        if input.len() != RSA3072_SIGNATURE_BYTES {
            return Err(error);
        }
        RsaJwk::from_components(input, &[1, 0, 1]).map(Self::Rsa3072).map_err(|_| error)
    }

    pub fn key_identity(&self) -> Result<TlsKeyIdentity, CertdKeyProtocolError> {
        let Self::Rsa3072(key) = self;
        rsa3072_key_identity(key).map_err(|_| CertdKeyProtocolError::InvalidPublicKey)
    }

    pub fn write(&self, output: &mut [u8]) -> Result<usize, CertdKeyProtocolError> {
        let Self::Rsa3072(key) = self;
        self.key_identity()?;
        let bytes = key.modulus();
        output
            .get_mut(..bytes.len())
            .ok_or(CertdKeyProtocolError::InvalidLength)?
            .copy_from_slice(bytes);
        Ok(bytes.len())
    }

    pub fn decode_tls_response(input: &[u8]) -> Result<Self, CertdKeyProtocolError> {
        let (encoded, identity) = input
            .split_at_checked(
                input
                    .len()
                    .checked_sub(32)
                    .ok_or(CertdKeyProtocolError::InvalidLength)?,
            )
            .ok_or(CertdKeyProtocolError::InvalidLength)?;
        let key = Self::decode(encoded)?;
        if identity != key.key_identity()?.0 {
            return Err(CertdKeyProtocolError::InvalidPublicKey);
        }
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertdAccountKeyRequest {
    pub account_identity: [u8; 16],
    pub directory_generation: u64,
    pub account_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertdTlsKeyRequest {
    pub identity: [u8; 16],
    pub key_generation: u64,
    pub policy_generation: u64,
    pub identifier_set_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertdKeyProtocolError {
    InvalidLength,
    InvalidIdentity,
    InvalidGeneration,
    InvalidDigest,
    InvalidPublicKey,
}

pub fn encode_certd_account_key_request(
    request: CertdAccountKeyRequest,
) -> Result<[u8; CERTD_ACCOUNT_KEY_REQUEST_BYTES], CertdKeyProtocolError> {
    validate_account(request)?;
    let mut output = [0u8; CERTD_ACCOUNT_KEY_REQUEST_BYTES];
    output[..16].copy_from_slice(&request.account_identity);
    output[16..24].copy_from_slice(&request.directory_generation.to_be_bytes());
    output[24..32].copy_from_slice(&request.account_generation.to_be_bytes());
    Ok(output)
}

pub fn decode_certd_account_key_request(
    input: &[u8],
) -> Result<CertdAccountKeyRequest, CertdKeyProtocolError> {
    if input.len() != CERTD_ACCOUNT_KEY_REQUEST_BYTES {
        return Err(CertdKeyProtocolError::InvalidLength);
    }
    let request = CertdAccountKeyRequest {
        account_identity: input[..16]
            .try_into()
            .map_err(|_| CertdKeyProtocolError::InvalidLength)?,
        directory_generation: read_u64(&input[16..24])?,
        account_generation: read_u64(&input[24..32])?,
    };
    validate_account(request)?;
    Ok(request)
}

pub fn encode_certd_tls_key_request(
    request: CertdTlsKeyRequest,
) -> Result<[u8; CERTD_TLS_KEY_REQUEST_BYTES], CertdKeyProtocolError> {
    validate_tls(request)?;
    let mut output = [0u8; CERTD_TLS_KEY_REQUEST_BYTES];
    output[..16].copy_from_slice(&request.identity);
    output[16..24].copy_from_slice(&request.key_generation.to_be_bytes());
    output[24..32].copy_from_slice(&request.policy_generation.to_be_bytes());
    output[32..64].copy_from_slice(&request.identifier_set_digest);
    Ok(output)
}

pub fn decode_certd_tls_key_request(
    input: &[u8],
) -> Result<CertdTlsKeyRequest, CertdKeyProtocolError> {
    if input.len() != CERTD_TLS_KEY_REQUEST_BYTES {
        return Err(CertdKeyProtocolError::InvalidLength);
    }
    let request = CertdTlsKeyRequest {
        identity: input[..16]
            .try_into()
            .map_err(|_| CertdKeyProtocolError::InvalidLength)?,
        key_generation: read_u64(&input[16..24])?,
        policy_generation: read_u64(&input[24..32])?,
        identifier_set_digest: input[32..64]
            .try_into()
            .map_err(|_| CertdKeyProtocolError::InvalidLength)?,
    };
    validate_tls(request)?;
    Ok(request)
}

fn validate_account(request: CertdAccountKeyRequest) -> Result<(), CertdKeyProtocolError> {
    if request.account_identity == [0; 16] {
        return Err(CertdKeyProtocolError::InvalidIdentity);
    }
    if request.directory_generation == 0 || request.account_generation == 0 {
        return Err(CertdKeyProtocolError::InvalidGeneration);
    }
    Ok(())
}

fn validate_tls(request: CertdTlsKeyRequest) -> Result<(), CertdKeyProtocolError> {
    if request.identity == [0; 16] {
        return Err(CertdKeyProtocolError::InvalidIdentity);
    }
    if request.key_generation == 0 || request.policy_generation == 0 {
        return Err(CertdKeyProtocolError::InvalidGeneration);
    }
    if request.identifier_set_digest == [0; 32] {
        return Err(CertdKeyProtocolError::InvalidDigest);
    }
    Ok(())
}

fn read_u64(input: &[u8]) -> Result<u64, CertdKeyProtocolError> {
    Ok(u64::from_be_bytes(
        input
            .try_into()
            .map_err(|_| CertdKeyProtocolError::InvalidLength)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_account_and_tls_requests_round_trip() {
        let account = CertdAccountKeyRequest {
            account_identity: [1; 16],
            directory_generation: 2,
            account_generation: 3,
        };
        let encoded = encode_certd_account_key_request(account).unwrap();
        assert_eq!(decode_certd_account_key_request(&encoded), Ok(account));
        let tls = CertdTlsKeyRequest {
            identity: [4; 16],
            key_generation: 5,
            policy_generation: 6,
            identifier_set_digest: [7; 32],
        };
        let encoded = encode_certd_tls_key_request(tls).unwrap();
        assert_eq!(decode_certd_tls_key_request(&encoded), Ok(tls));
    }

    #[test]
    fn truncation_zero_bindings_and_invalid_public_keys_fail_closed() {
        assert_eq!(
            decode_certd_account_key_request(&[0; 31]),
            Err(CertdKeyProtocolError::InvalidLength)
        );
        assert_eq!(
            decode_certd_tls_key_request(&[0; CERTD_TLS_KEY_REQUEST_BYTES]),
            Err(CertdKeyProtocolError::InvalidIdentity)
        );
        assert!(matches!(
            CertdPublicKey::decode_tls_response(&[0; 97]),
            Err(CertdKeyProtocolError::InvalidPublicKey)
        ));
    }
}
