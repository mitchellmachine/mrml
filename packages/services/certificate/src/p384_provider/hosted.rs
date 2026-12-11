use super::*;
use crate::UnixCertdSession;
use core::ops::Range;
use std::path::{Path, PathBuf};

/// One authenticated signing route for a pre-approved immutable leaf.
/// The owner supplies a dedicated activation capability and leased request IDs.
pub struct HostedP384ProviderClient<'a> {
    leaf_der: &'a [u8],
    binding: P384ProviderBinding,
    path: PathBuf,
    peers: P384ProviderPeers,
    capability: CertdChannelCapability,
    requests: Mutex<Range<u64>>,
}

impl<'a> HostedP384ProviderClient<'a> {
    pub fn new(
        leaf_der: &'a [u8],
        binding: P384ProviderBinding,
        path: &Path,
        peers: P384ProviderPeers,
        capability: CertdChannelCapability,
        requests: Range<u64>,
    ) -> Result<Self, P384ProviderError> {
        binding.leaf(leaf_der)?;
        if !path.is_absolute() || requests.start == 0 || requests.is_empty() {
            return Err(P384ProviderError::InvalidBinding);
        }
        Ok(Self {
            leaf_der,
            binding,
            path: path.to_path_buf(),
            peers,
            capability,
            requests: Mutex::new(requests),
        })
    }

    pub fn sign_certificate_verify(
        &self,
        transcript: &[u8; 32],
        output: &mut [u8; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES],
    ) -> Result<usize, P384ProviderError> {
        output.fill(0);
        let mut requests = self
            .requests
            .try_lock()
            .map_err(|_| P384ProviderError::Busy)?;
        let request_id = requests.next().ok_or(P384ProviderError::Unavailable)?;
        let leaf = self.binding.leaf(self.leaf_der)?;
        let mut nonce = [0; 32];
        mrml_runtime::fill_random(&mut nonce).map_err(|_| P384ProviderError::Unavailable)?;
        if nonce == [0; 32] {
            return Err(P384ProviderError::Unavailable);
        }
        let payload = request_payload(&self.binding, transcript, &nonce);
        let mut frame = [0; P384_PROVIDER_REQUEST_FRAME_BYTES];
        let length = encode_certd_channel_request(
            CertdChannelRequest {
                role: ROLE,
                operation: OPERATION,
                request_id,
                peer: self.peers.certd,
                payload: &payload,
            },
            &self.capability,
            &mut frame,
        )
        .map_err(|_| P384ProviderError::Authentication)?;
        let mut session =
            UnixCertdSession::connect(&self.path).map_err(|_| P384ProviderError::Unavailable)?;
        if session.observed_peer() != self.peers.provider {
            return Err(P384ProviderError::Authentication);
        }
        session
            .write_frame(&frame[..length])
            .map_err(|_| P384ProviderError::Unavailable)?;
        let mut reply = [0; P384_PROVIDER_RESPONSE_FRAME_BYTES];
        let length = session
            .read_frame(&mut reply)
            .map_err(|_| P384ProviderError::Unavailable)?;
        let response = decode_certd_channel_request(
            &reply[..length],
            session.observed_peer(),
            CertdChannelPolicy {
                role: ROLE,
                peer: self.peers.provider,
            },
            &self.capability,
            &mut CertdReplayWindow::new(),
        )
        .map_err(|_| P384ProviderError::Authentication)?;
        if response.operation != OPERATION || response.request_id != request_id {
            return Err(P384ProviderError::Authentication);
        }
        let signature = verify_response(response.payload, &payload, &leaf, transcript)?;
        output[..signature.len()].copy_from_slice(signature);
        Ok(signature.len())
    }
}

impl<K: P384CertificateVerifyKey> P384Provider<'_, K> {
    /// Respond to one request using kernel-observed credentials of the session.
    pub fn serve_session(&self, session: &mut UnixCertdSession) -> Result<(), P384ProviderError> {
        let mut frame = [0; P384_PROVIDER_REQUEST_FRAME_BYTES];
        let length = session
            .read_frame(&mut frame)
            .map_err(|_| P384ProviderError::Authentication)?;
        let mut reply = [0; P384_PROVIDER_RESPONSE_FRAME_BYTES];
        let length = self.respond(session.observed_peer(), &frame[..length], &mut reply)?;
        session
            .write_frame(&reply[..length])
            .map_err(|_| P384ProviderError::Unavailable)
    }
}
