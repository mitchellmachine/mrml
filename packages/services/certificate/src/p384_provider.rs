//! Use-only P-384 TLS server CertificateVerify provider handoff.
//!
//! The owner provisions an already authorized leaf and a dedicated channel
//! capability for each activation. The provider implementation owns the key.
//! Neither this handoff nor the wire framing qualifies its private operation.

extern crate std;

use crate::{
    CERTD_CHANNEL_HEADER_BYTES, CertdChannelCapability, CertdChannelOperation, CertdChannelPolicy,
    CertdChannelRequest, CertdChannelRole, CertdPeerIdentity, CertdReplayWindow,
    MAX_CERTIFICATE_DER_BYTES, TlsSigningRoute, decode_certd_channel_request,
    encode_certd_channel_request,
};
use mrml_crypto::Sha256;
use mrml_tls::{Certificate, ECDSA_SECP384R1_SHA384, tls13_server_certificate_verify_input};
use std::sync::Mutex;

#[cfg(target_os = "linux")]
mod hosted;
#[cfg(target_os = "linux")]
pub use hosted::HostedP384ProviderClient;

pub const MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES: usize = 104;
const BINDING_BYTES: usize = 136;
const REQUEST_BYTES: usize = BINDING_BYTES + 64;
const RESPONSE_BYTES: usize = 33 + MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES;
pub const P384_PROVIDER_REQUEST_FRAME_BYTES: usize = CERTD_CHANNEL_HEADER_BYTES + REQUEST_BYTES;
pub const P384_PROVIDER_RESPONSE_FRAME_BYTES: usize = CERTD_CHANNEL_HEADER_BYTES + RESPONSE_BYTES;

const ROLE: CertdChannelRole = CertdChannelRole::P384Provider;
const OPERATION: CertdChannelOperation = CertdChannelOperation::SignP384CertificateVerify;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P384ProviderError {
    InvalidBinding,
    Authentication,
    Busy,
    Unavailable,
    InvalidSignature,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct P384ProviderBinding {
    route: TlsSigningRoute,
    key_generation: u64,
    policy_generation: u64,
    leaf_sha256: [u8; 32],
}

impl P384ProviderBinding {
    pub fn new(
        leaf_der: &[u8],
        route: TlsSigningRoute,
        key_generation: u64,
        policy_generation: u64,
    ) -> Result<Self, P384ProviderError> {
        if route.identity.0 == [0; 16]
            || route.identity_generation == 0
            || route.route_generation == 0
            || route.capability_id == [0; 16]
            || key_generation == 0
            || policy_generation == 0
            || leaf_der.len() > MAX_CERTIFICATE_DER_BYTES
        {
            return Err(P384ProviderError::InvalidBinding);
        }
        let binding = Self {
            route,
            key_generation,
            policy_generation,
            leaf_sha256: Sha256::digest(leaf_der),
        };
        binding.leaf(leaf_der)?;
        Ok(binding)
    }

    pub const fn spki_sha256(&self) -> [u8; 32] {
        self.route.key_identity.0
    }

    fn leaf<'a>(&self, leaf_der: &'a [u8]) -> Result<Certificate<'a>, P384ProviderError> {
        let invalid = P384ProviderError::InvalidBinding;
        if leaf_der.len() > MAX_CERTIFICATE_DER_BYTES
            || Sha256::digest(leaf_der) != self.leaf_sha256
        {
            return Err(invalid);
        }
        let leaf = Certificate::parse(leaf_der).map_err(|_| invalid)?;
        leaf.require_p384_public_key().map_err(|_| invalid)?;
        leaf.require_server_auth().map_err(|_| invalid)?;
        leaf.verify_time_now().map_err(|_| invalid)?;
        if leaf.spki_sha256() != self.spki_sha256() {
            return Err(invalid);
        }
        Ok(leaf)
    }

    fn encode(&self) -> [u8; BINDING_BYTES] {
        let mut out = [0; BINDING_BYTES];
        out[..8].copy_from_slice(b"MRMLP381");
        out[8..24].copy_from_slice(&self.route.identity.0);
        out[24..32].copy_from_slice(&self.route.identity_generation.to_be_bytes());
        out[32..40].copy_from_slice(&self.key_generation.to_be_bytes());
        out[40..48].copy_from_slice(&self.route.route_generation.to_be_bytes());
        out[48..56].copy_from_slice(&self.policy_generation.to_be_bytes());
        out[56..72].copy_from_slice(&self.route.capability_id);
        out[72..104].copy_from_slice(&self.leaf_sha256);
        out[104..].copy_from_slice(&self.route.key_identity.0);
        out
    }
}

/// Can only be constructed by an endpoint after authenticating an exact request.
pub struct P384CertificateVerify {
    binding: P384ProviderBinding,
    transcript: [u8; 32],
}

impl P384CertificateVerify {
    pub const fn binding(&self) -> P384ProviderBinding {
        self.binding
    }

    pub fn signing_input(&self) -> [u8; 130] {
        tls13_server_certificate_verify_input(&self.transcript)
    }
}

/// A use-only provider key. Return the canonical DER ECDSA/SHA-384 signature
/// over the approved input. No general signing operation is part of this trait.
pub trait P384CertificateVerifyKey {
    fn spki_sha256(&self) -> [u8; 32];

    fn sign_tls13_server_certificate_verify(
        &mut self,
        approved: &P384CertificateVerify,
        signature: &mut [u8; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES],
    ) -> Result<usize, P384ProviderError>;
}

#[derive(Clone, Copy)]
pub struct P384ProviderPeers {
    certd: CertdPeerIdentity,
    provider: CertdPeerIdentity,
}

impl P384ProviderPeers {
    pub fn new(
        certd: CertdPeerIdentity,
        provider: CertdPeerIdentity,
    ) -> Result<Self, P384ProviderError> {
        if certd.uid == 0
            || provider.uid == 0
            || certd.uid == provider.uid
            || certd.gid == 0
            || provider.gid == 0
        {
            return Err(P384ProviderError::Authentication);
        }
        Ok(Self { certd, provider })
    }
}

struct ProviderState<K> {
    replay: CertdReplayWindow,
    key: K,
}

pub struct P384Provider<'a, K> {
    leaf_der: &'a [u8],
    binding: P384ProviderBinding,
    peers: P384ProviderPeers,
    capability: CertdChannelCapability,
    state: Mutex<ProviderState<K>>,
}

impl<'a, K: P384CertificateVerifyKey> P384Provider<'a, K> {
    pub fn new(
        leaf_der: &'a [u8],
        binding: P384ProviderBinding,
        peers: P384ProviderPeers,
        capability: CertdChannelCapability,
        key: K,
    ) -> Result<Self, P384ProviderError> {
        binding.leaf(leaf_der)?;
        if key.spki_sha256() != binding.spki_sha256() {
            return Err(P384ProviderError::InvalidBinding);
        }
        Ok(Self {
            leaf_der,
            binding,
            peers,
            capability,
            state: Mutex::new(ProviderState {
                replay: CertdReplayWindow::new(),
                key,
            }),
        })
    }

    /// Authenticate a frame against a peer identity obtained from the transport.
    /// Each activation admits one signature at a time and has no waiting queue.
    pub fn respond(
        &self,
        observed_peer: CertdPeerIdentity,
        input: &[u8],
        output: &mut [u8; P384_PROVIDER_RESPONSE_FRAME_BYTES],
    ) -> Result<usize, P384ProviderError> {
        output.fill(0);
        if input.len() != P384_PROVIDER_REQUEST_FRAME_BYTES {
            return Err(P384ProviderError::Authentication);
        }
        let mut state = self.state.try_lock().map_err(|_| P384ProviderError::Busy)?;
        let request = decode_certd_channel_request(
            input,
            observed_peer,
            CertdChannelPolicy {
                role: ROLE,
                peer: self.peers.certd,
            },
            &self.capability,
            &mut state.replay,
        )
        .map_err(|_| P384ProviderError::Authentication)?;
        let (binding, fields) = request.payload.split_at(BINDING_BYTES);
        let (transcript, nonce) = fields.split_at(32);
        if binding != self.binding.encode() || nonce == [0; 32] {
            return Err(P384ProviderError::InvalidBinding);
        }
        let approved = P384CertificateVerify {
            binding: self.binding,
            transcript: transcript
                .try_into()
                .map_err(|_| P384ProviderError::Authentication)?,
        };
        let leaf = self.binding.leaf(self.leaf_der)?;
        let mut signature = [0; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES];
        let length = state
            .key
            .sign_tls13_server_certificate_verify(&approved, &mut signature)?;
        let signature = signature
            .get(..length)
            .ok_or(P384ProviderError::InvalidSignature)?;
        verify_signature(&leaf, &approved.transcript, signature)?;
        let mut response = [0; RESPONSE_BYTES];
        response[..32].copy_from_slice(&Sha256::digest(request.payload));
        response[32] = length as u8;
        response[33..33 + length].copy_from_slice(signature);
        encode_certd_channel_request(
            CertdChannelRequest {
                role: ROLE,
                operation: OPERATION,
                request_id: request.request_id,
                peer: self.peers.provider,
                payload: &response,
            },
            &self.capability,
            output,
        )
        .map_err(|_| P384ProviderError::Authentication)
    }
}

fn verify_signature(
    leaf: &Certificate<'_>,
    transcript: &[u8; 32],
    signature: &[u8],
) -> Result<(), P384ProviderError> {
    leaf.verify_tls13_server_certificate_verify(transcript, ECDSA_SECP384R1_SHA384, signature)
        .map_err(|_| P384ProviderError::InvalidSignature)
}

#[cfg(any(target_os = "linux", test))]
fn request_payload(
    binding: &P384ProviderBinding,
    transcript: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; REQUEST_BYTES] {
    let mut payload = [0; REQUEST_BYTES];
    payload[..BINDING_BYTES].copy_from_slice(&binding.encode());
    payload[BINDING_BYTES..BINDING_BYTES + 32].copy_from_slice(transcript);
    payload[BINDING_BYTES + 32..].copy_from_slice(nonce);
    payload
}

#[cfg(any(target_os = "linux", test))]
fn verify_response<'a>(
    response: &'a [u8],
    request: &[u8; REQUEST_BYTES],
    leaf: &Certificate<'_>,
    transcript: &[u8; 32],
) -> Result<&'a [u8], P384ProviderError> {
    let response: &[u8; RESPONSE_BYTES] = response
        .try_into()
        .map_err(|_| P384ProviderError::Authentication)?;
    if response[..32] != Sha256::digest(request) {
        return Err(P384ProviderError::Authentication);
    }
    let length = usize::from(response[32]);
    let (signature, padding) = response[33..]
        .split_at_checked(length)
        .ok_or(P384ProviderError::InvalidSignature)?;
    if padding.iter().any(|&byte| byte != 0) {
        return Err(P384ProviderError::InvalidSignature);
    }
    verify_signature(leaf, transcript, signature)?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TlsIdentityId, TlsKeyIdentity};
    use std::{fs, path::PathBuf, vec::Vec};

    struct PublicVector {
        spki: [u8; 32],
        signature: Vec<u8>,
    }

    impl P384CertificateVerifyKey for PublicVector {
        fn spki_sha256(&self) -> [u8; 32] {
            self.spki
        }

        fn sign_tls13_server_certificate_verify(
            &mut self,
            approved: &P384CertificateVerify,
            signature: &mut [u8; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES],
        ) -> Result<usize, P384ProviderError> {
            assert_eq!(approved.binding().spki_sha256(), self.spki);
            let signed = approved.signing_input();
            assert_eq!(&signed[..64], &[0x20; 64]);
            assert_eq!(&signed[64..98], b"TLS 1.3, server CertificateVerify\0");
            assert_eq!(&signed[98..], &[0x45; 32]);
            signature[..self.signature.len()].copy_from_slice(&self.signature);
            Ok(self.signature.len())
        }
    }

    #[test]
    fn channel_admits_only_the_role_specific_operation() {
        assert!(OPERATION.allowed_for(ROLE));
        assert!(!OPERATION.allowed_for(CertdChannelRole::RsaProvider));
        assert!(!CertdChannelOperation::SignBoundRsaDigest.allowed_for(ROLE));
        assert!(!CertdChannelOperation::SignAcmeJws.allowed_for(ROLE));
    }

    #[test]
    #[ignore = "requires the public P-384 leaf and independent signature vector"]
    fn exact_authenticated_response_and_refusals() {
        let fixture = PathBuf::from(std::env::var_os("MRML_P384_PROVIDER_PUBLIC_FIXTURE").unwrap());
        let leaf_der = fs::read(fixture.join("leaf.der")).unwrap();
        let leaf = Certificate::parse(&leaf_der).unwrap();
        let spki = leaf.spki_sha256();
        let route = TlsSigningRoute {
            identity: TlsIdentityId([7; 16]),
            identity_generation: 8,
            key_identity: TlsKeyIdentity(spki),
            route_generation: 9,
            capability_id: [10; 16],
        };
        let binding = P384ProviderBinding::new(&leaf_der, route, 11, 12).unwrap();
        let sender = CertdPeerIdentity {
            uid: 65534,
            gid: 65534,
        };
        let peer = CertdPeerIdentity {
            uid: 1000,
            gid: 65534,
        };
        assert!(P384ProviderPeers::new(sender, sender).is_err());
        let peers = P384ProviderPeers::new(sender, peer).unwrap();
        let capability = CertdChannelCapability::new([13; 32]).unwrap();
        let signature = fs::read(fixture.join("signature.der")).unwrap();
        let provider = P384Provider::new(
            &leaf_der,
            binding,
            peers,
            CertdChannelCapability::new([13; 32]).unwrap(),
            PublicVector {
                spki,
                signature: signature.clone(),
            },
        )
        .unwrap();
        let transcript = [0x45; 32];
        let payload = request_payload(&binding, &transcript, &[14; 32]);
        let frame = |request_id, payload: &[u8]| {
            let mut frame = [0; P384_PROVIDER_REQUEST_FRAME_BYTES];
            assert_eq!(
                encode_certd_channel_request(
                    CertdChannelRequest {
                        role: ROLE,
                        operation: OPERATION,
                        request_id,
                        peer: sender,
                        payload,
                    },
                    &capability,
                    &mut frame,
                )
                .unwrap(),
                frame.len(),
            );
            frame
        };
        let mut output = [0; P384_PROVIDER_RESPONSE_FRAME_BYTES];
        let request = frame(1, &payload);
        {
            let _busy = provider.state.lock().unwrap();
            assert_eq!(
                provider.respond(sender, &request, &mut output),
                Err(P384ProviderError::Busy)
            );
        }
        assert_eq!(
            provider.respond(peer, &request, &mut output),
            Err(P384ProviderError::Authentication)
        );
        provider.respond(sender, &request, &mut output).unwrap();
        let reply = decode_certd_channel_request(
            &output,
            peer,
            CertdChannelPolicy { role: ROLE, peer },
            &capability,
            &mut CertdReplayWindow::new(),
        )
        .unwrap();
        assert_eq!(reply.request_id, 1);
        assert_eq!(
            verify_response(reply.payload, &payload, &leaf, &transcript),
            Ok(signature.as_slice())
        );
        assert_eq!(
            verify_response(reply.payload, &payload, &leaf, &[0x46; 32]),
            Err(P384ProviderError::InvalidSignature)
        );
        let fresh_challenge = request_payload(&binding, &transcript, &[15; 32]);
        assert_eq!(
            verify_response(reply.payload, &fresh_challenge, &leaf, &transcript),
            Err(P384ProviderError::Authentication)
        );
        assert_eq!(
            provider.respond(sender, &request, &mut output),
            Err(P384ProviderError::Authentication)
        );

        let replaced = P384ProviderBinding::new(&leaf_der, route, 11, 13).unwrap();
        let request = frame(2, &request_payload(&replaced, &transcript, &[14; 32]));
        assert_eq!(
            provider.respond(sender, &request, &mut output),
            Err(P384ProviderError::InvalidBinding)
        );
        let mut request = frame(3, &payload);
        request[64] ^= 1;
        assert_eq!(
            provider.respond(sender, &request, &mut output),
            Err(P384ProviderError::Authentication)
        );
        assert!(output.iter().all(|&byte| byte == 0));
    }
}
