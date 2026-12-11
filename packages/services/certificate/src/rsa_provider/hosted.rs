extern crate std;

use super::*;
use crate::{
    CERTD_CHANNEL_HEADER_BYTES, CertdChannelCapability, CertdChannelOperation, CertdChannelPolicy,
    CertdChannelRequest, CertdChannelRole, CertdPeerIdentity, CertdReplayWindow, UnixCertdSession,
    decode_certd_channel_request, encode_certd_channel_request,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone)]
pub struct HostedRsaProviderChannel(Arc<ProviderChannel>);

struct ProviderChannel {
    path: PathBuf,
    caller: CertdPeerIdentity,
    peer: CertdPeerIdentity,
    capability: CertdChannelCapability,
    next_request_id: AtomicU64,
}

impl HostedRsaProviderChannel {
    pub fn new(
        path: &Path,
        caller: CertdPeerIdentity,
        peer: CertdPeerIdentity,
        capability: CertdChannelCapability,
    ) -> Result<Self, Rsa3072ProviderError> {
        if !path.is_absolute()
            || caller.uid == 0
            || peer.uid == 0
            || caller.gid == 0
            || peer.gid == 0
        {
            return Err(Rsa3072ProviderError::Unavailable);
        }
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Rsa3072ProviderError::Unavailable)?;
        let first =
            u64::try_from(time.as_nanos()).map_err(|_| Rsa3072ProviderError::Unavailable)?;
        Ok(Self(Arc::new(ProviderChannel {
            path: path.to_path_buf(),
            caller,
            peer,
            capability,
            next_request_id: AtomicU64::new(first),
        })))
    }

    /// Prove the persisted key on every startup before it is eligible for use.
    pub fn bind(
        &self,
        binding: RsaProviderBinding,
    ) -> Result<HostedRsaProvider, Rsa3072ProviderError> {
        let mut provider = HostedRsaProvider {
            binding,
            channel: self.clone(),
        };
        let mut challenge = [0; 32];
        mrml_runtime::fill_random(&mut challenge).map_err(|_| Rsa3072ProviderError::Unavailable)?;
        let mut digest = Sha256::new();
        digest.update(b"MRML Certd RSA provider binding proof v1\0");
        digest.update(&binding.encode()?);
        digest.update(&challenge);
        let digest = digest.finalize();
        let mut signature = [0; RSA3072_SIGNATURE_BYTES];
        provider.sign_pkcs1_sha256(&digest, &mut signature)?;
        if binding.role == RsaProviderKeyRole::Certificate {
            provider.sign_pss_sha256(&digest, &mut signature)?;
        }
        Ok(provider)
    }
}

pub struct HostedRsaProvider {
    binding: RsaProviderBinding,
    channel: HostedRsaProviderChannel,
}

impl HostedRsaProvider {
    fn sign(
        &self,
        purpose: RsaKeyPurpose,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        signature.fill(0);
        let failure = Rsa3072ProviderError::Unavailable;
        let channel = &self.channel.0;
        let mut nonce = [0; 32];
        mrml_runtime::fill_random(&mut nonce).map_err(|_| failure)?;
        let request = RsaProviderRequest {
            binding: self.binding,
            purpose,
            nonce,
            digest: *digest,
        }
        .encode()?;
        let request_id = channel
            .next_request_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| failure)?;
        let role = CertdChannelRole::RsaProvider;
        let operation = CertdChannelOperation::SignBoundRsaDigest;
        let mut outgoing = [0; CERTD_CHANNEL_HEADER_BYTES + RSA_PROVIDER_REQUEST_BYTES];
        let length = encode_certd_channel_request(
            CertdChannelRequest {
                role,
                operation,
                request_id,
                peer: channel.caller,
                payload: &request,
            },
            &channel.capability,
            &mut outgoing,
        )
        .map_err(|_| failure)?;
        let mut session = UnixCertdSession::connect(&channel.path).map_err(|_| failure)?;
        if session.observed_peer() != channel.peer {
            return Err(failure);
        }
        session
            .write_frame(&outgoing[..length])
            .map_err(|_| failure)?;
        let mut incoming = [0; CERTD_CHANNEL_HEADER_BYTES + RSA_PROVIDER_RESPONSE_BYTES];
        let length = session.read_frame(&mut incoming).map_err(|_| failure)?;
        let response = decode_certd_channel_request(
            &incoming[..length],
            session.observed_peer(),
            CertdChannelPolicy {
                role,
                peer: channel.peer,
            },
            &channel.capability,
            &mut CertdReplayWindow::new(),
        )
        .map_err(|_| failure)?;
        if response.request_id != request_id
            || response.operation != operation
            || response.payload.len() != RSA_PROVIDER_RESPONSE_BYTES
            || response.payload[..32] != Sha256::digest(&request)
        {
            return Err(failure);
        }
        let signature_bytes = &response.payload[32..];
        let modulus = self.binding.public_key.modulus();
        match purpose {
            RsaKeyPurpose::AccountJws | RsaKeyPurpose::CertificateCsr => {
                mrml_crypto::rsa_pkcs1_sha256_verify_digest(
                    modulus,
                    &[1, 0, 1],
                    digest,
                    signature_bytes,
                )
            }
            RsaKeyPurpose::TlsCertificateVerify => mrml_crypto::rsa_pss_sha256_verify_digest(
                modulus,
                &[1, 0, 1],
                digest,
                signature_bytes,
            ),
        }
        .map_err(|_| failure)?;
        signature.copy_from_slice(signature_bytes);
        Ok(())
    }
}

impl Rsa3072SigningProvider for HostedRsaProvider {
    fn sign_pkcs1_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        let purpose = match self.binding.role {
            RsaProviderKeyRole::Account => RsaKeyPurpose::AccountJws,
            RsaProviderKeyRole::Certificate => RsaKeyPurpose::CertificateCsr,
        };
        self.sign(purpose, digest, signature)
    }

    fn sign_pss_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        self.sign(RsaKeyPurpose::TlsCertificateVerify, digest, signature)
    }
}
