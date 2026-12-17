use mrml_crypto::{Sha256, erase_secret_bytes, hmac_sha256};

pub const CERTD_CHANNEL_HEADER_BYTES: usize = 96;
pub const MAX_CERTD_CHANNEL_PAYLOAD_BYTES: usize = 16 * 1024;
pub const CERTD_CHANNEL_CAPABILITY_BYTES: usize = 32;
const MAGIC: &[u8; 8] = b"MRMLCDV1";
const VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CertdChannelRole {
    Gitd = 1,
    Acmed = 2,
    RsaProvider = 3,
    P384Provider = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CertdChannelOperation {
    Health = 1,
    GetIdentitySnapshot = 2,
    SignTls13CertificateVerify = 3,
    WaitForIdentityGeneration = 4,
    GetAcmeAccountPublicIdentity = 16,
    SignAcmeJws = 17,
    CreateTlsKeyGeneration = 18,
    CreateCertificateSigningRequest = 19,
    StageCertificateCandidate = 20,
    ActivateCertificateGeneration = 21,
    RetireCertificateGeneration = 22,
    GetCertificateLifecycleStatus = 23,
    RequestCertificateKeyProofForRevocation = 24,
    GetActiveCertificateForRevocation = 25,
    CreateAccountRolloverInnerJws = 26,
    SignBoundRsaDigest = 32,
    SignP384CertificateVerify = 33,
}

impl CertdChannelOperation {
    fn parse(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Health,
            2 => Self::GetIdentitySnapshot,
            3 => Self::SignTls13CertificateVerify,
            4 => Self::WaitForIdentityGeneration,
            16 => Self::GetAcmeAccountPublicIdentity,
            17 => Self::SignAcmeJws,
            18 => Self::CreateTlsKeyGeneration,
            19 => Self::CreateCertificateSigningRequest,
            20 => Self::StageCertificateCandidate,
            21 => Self::ActivateCertificateGeneration,
            22 => Self::RetireCertificateGeneration,
            23 => Self::GetCertificateLifecycleStatus,
            24 => Self::RequestCertificateKeyProofForRevocation,
            25 => Self::GetActiveCertificateForRevocation,
            26 => Self::CreateAccountRolloverInnerJws,
            32 => Self::SignBoundRsaDigest,
            33 => Self::SignP384CertificateVerify,
            _ => return None,
        })
    }

    pub const fn allowed_for(self, role: CertdChannelRole) -> bool {
        match role {
            CertdChannelRole::Gitd => matches!(
                self,
                Self::Health
                    | Self::GetIdentitySnapshot
                    | Self::SignTls13CertificateVerify
                    | Self::WaitForIdentityGeneration
            ),
            CertdChannelRole::Acmed => matches!(
                self,
                Self::Health
                    | Self::GetAcmeAccountPublicIdentity
                    | Self::SignAcmeJws
                    | Self::CreateTlsKeyGeneration
                    | Self::CreateCertificateSigningRequest
                    | Self::StageCertificateCandidate
                    | Self::ActivateCertificateGeneration
                    | Self::RetireCertificateGeneration
                    | Self::GetCertificateLifecycleStatus
                    | Self::RequestCertificateKeyProofForRevocation
                    | Self::GetActiveCertificateForRevocation
                    | Self::CreateAccountRolloverInnerJws
            ),
            CertdChannelRole::RsaProvider => matches!(self, Self::SignBoundRsaDigest),
            CertdChannelRole::P384Provider => matches!(self, Self::SignP384CertificateVerify),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertdPeerIdentity {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertdChannelPolicy {
    pub role: CertdChannelRole,
    pub peer: CertdPeerIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertdChannelRequest<'a> {
    pub role: CertdChannelRole,
    pub operation: CertdChannelOperation,
    pub request_id: u64,
    pub peer: CertdPeerIdentity,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertdChannelError {
    InvalidCapability,
    InvalidFrame,
    WrongRole,
    UnauthorizedOperation,
    UnauthorizedPeer,
    PayloadLimit,
    OutputTooSmall,
    AuthenticationFailed,
    Replay,
}

pub struct CertdChannelCapability {
    key: [u8; CERTD_CHANNEL_CAPABILITY_BYTES],
}

impl CertdChannelCapability {
    pub fn new(key: [u8; CERTD_CHANNEL_CAPABILITY_BYTES]) -> Result<Self, CertdChannelError> {
        if key == [0; CERTD_CHANNEL_CAPABILITY_BYTES] {
            return Err(CertdChannelError::InvalidCapability);
        }
        Ok(Self { key })
    }

    fn tag(&self, authenticated_header: &[u8], payload: &[u8]) -> [u8; 32] {
        hmac_sha256(
            &self.key,
            &[b"MRML certd channel v1", authenticated_header, payload],
        )
    }
}

impl Drop for CertdChannelCapability {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.key);
    }
}

pub struct CertdReplayWindow {
    highest_request_id: u64,
    seen: u64,
}

impl CertdReplayWindow {
    pub const fn new() -> Self {
        Self {
            highest_request_id: 0,
            seen: 0,
        }
    }

    pub fn accept(&mut self, request_id: u64) -> Result<(), CertdChannelError> {
        if request_id == 0 {
            return Err(CertdChannelError::Replay);
        }
        // Allocation order need not match arrival order across authenticated
        // Unix sessions. Retain exactly 64 sequence positions, not connections.
        if request_id > self.highest_request_id {
            let distance = request_id - self.highest_request_id;
            self.seen = if distance >= 64 {
                1
            } else {
                (self.seen << distance) | 1
            };
            self.highest_request_id = request_id;
        } else {
            let age = self.highest_request_id - request_id;
            if age >= 64 || self.seen & (1u64 << age) != 0 {
                return Err(CertdChannelError::Replay);
            }
            self.seen |= 1u64 << age;
        }
        Ok(())
    }
}

impl Default for CertdReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

pub fn encode_certd_channel_request(
    request: CertdChannelRequest<'_>,
    capability: &CertdChannelCapability,
    output: &mut [u8],
) -> Result<usize, CertdChannelError> {
    validate_request(request)?;
    let written = CERTD_CHANNEL_HEADER_BYTES
        .checked_add(request.payload.len())
        .ok_or(CertdChannelError::PayloadLimit)?;
    if output.len() < written {
        return Err(CertdChannelError::OutputTooSmall);
    }
    output[..written].fill(0);
    output[..8].copy_from_slice(MAGIC);
    output[8..10].copy_from_slice(&VERSION.to_be_bytes());
    output[10] = request.role as u8;
    output[11] = request.operation as u8;
    output[12..20].copy_from_slice(&request.request_id.to_be_bytes());
    output[20..24].copy_from_slice(&(request.payload.len() as u32).to_be_bytes());
    output[24..28].copy_from_slice(&request.peer.uid.to_be_bytes());
    output[28..32].copy_from_slice(&request.peer.gid.to_be_bytes());
    output[32..64].copy_from_slice(&Sha256::digest(request.payload));
    output[CERTD_CHANNEL_HEADER_BYTES..written].copy_from_slice(request.payload);
    let tag = capability.tag(&output[..64], request.payload);
    output[64..96].copy_from_slice(&tag);
    Ok(written)
}

pub fn decode_certd_channel_request<'a>(
    input: &'a [u8],
    observed_peer: CertdPeerIdentity,
    policy: CertdChannelPolicy,
    capability: &CertdChannelCapability,
    replay: &mut CertdReplayWindow,
) -> Result<CertdChannelRequest<'a>, CertdChannelError> {
    if input.len() < CERTD_CHANNEL_HEADER_BYTES
        || &input[..8] != MAGIC
        || u16::from_be_bytes([input[8], input[9]]) != VERSION
    {
        return Err(CertdChannelError::InvalidFrame);
    }
    let role = match input[10] {
        1 => CertdChannelRole::Gitd,
        2 => CertdChannelRole::Acmed,
        3 => CertdChannelRole::RsaProvider,
        4 => CertdChannelRole::P384Provider,
        _ => return Err(CertdChannelError::InvalidFrame),
    };
    let operation =
        CertdChannelOperation::parse(input[11]).ok_or(CertdChannelError::UnauthorizedOperation)?;
    let payload_length = u32::from_be_bytes(
        input[20..24]
            .try_into()
            .map_err(|_| CertdChannelError::InvalidFrame)?,
    ) as usize;
    if payload_length > MAX_CERTD_CHANNEL_PAYLOAD_BYTES
        || CERTD_CHANNEL_HEADER_BYTES.checked_add(payload_length) != Some(input.len())
    {
        return Err(CertdChannelError::PayloadLimit);
    }
    if role != policy.role {
        return Err(CertdChannelError::WrongRole);
    }
    let claimed_peer = CertdPeerIdentity {
        uid: u32::from_be_bytes(
            input[24..28]
                .try_into()
                .map_err(|_| CertdChannelError::InvalidFrame)?,
        ),
        gid: u32::from_be_bytes(
            input[28..32]
                .try_into()
                .map_err(|_| CertdChannelError::InvalidFrame)?,
        ),
    };
    if observed_peer != policy.peer || claimed_peer != observed_peer {
        return Err(CertdChannelError::UnauthorizedPeer);
    }
    if !operation.allowed_for(role) {
        return Err(CertdChannelError::UnauthorizedOperation);
    }
    let payload = &input[CERTD_CHANNEL_HEADER_BYTES..];
    if input[32..64] != Sha256::digest(payload) {
        return Err(CertdChannelError::InvalidFrame);
    }
    let expected = capability.tag(&input[..64], payload);
    let mut difference = 0u8;
    for index in 0..expected.len() {
        difference |= expected[index] ^ input[64 + index];
    }
    if difference != 0 {
        return Err(CertdChannelError::AuthenticationFailed);
    }
    let request_id = u64::from_be_bytes(
        input[12..20]
            .try_into()
            .map_err(|_| CertdChannelError::InvalidFrame)?,
    );
    replay.accept(request_id)?;
    Ok(CertdChannelRequest {
        role,
        operation,
        request_id,
        peer: claimed_peer,
        payload,
    })
}

fn validate_request(request: CertdChannelRequest<'_>) -> Result<(), CertdChannelError> {
    if request.request_id == 0 {
        return Err(CertdChannelError::Replay);
    }
    if request.payload.len() > MAX_CERTD_CHANNEL_PAYLOAD_BYTES {
        return Err(CertdChannelError::PayloadLimit);
    }
    if !request.operation.allowed_for(request.role) {
        return Err(CertdChannelError::UnauthorizedOperation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_capability(value: u8) -> CertdChannelCapability {
        CertdChannelCapability::new([value; 32]).unwrap()
    }

    #[test]
    fn exact_role_peer_capability_and_replay_are_enforced() {
        let peer = CertdPeerIdentity {
            uid: 21001,
            gid: 21902,
        };
        let policy = CertdChannelPolicy {
            role: CertdChannelRole::Gitd,
            peer,
        };
        let request = CertdChannelRequest {
            role: CertdChannelRole::Gitd,
            operation: CertdChannelOperation::SignTls13CertificateVerify,
            request_id: 7,
            peer,
            payload: &[9; 32],
        };
        let capability = make_capability(0x41);
        let mut encoded = [0u8; 256];
        let length = encode_certd_channel_request(request, &capability, &mut encoded).unwrap();
        let mut replay = CertdReplayWindow::new();
        assert_eq!(
            decode_certd_channel_request(
                &encoded[..length],
                peer,
                policy,
                &capability,
                &mut replay,
            )
            .unwrap(),
            request
        );
        assert_eq!(
            decode_certd_channel_request(
                &encoded[..length],
                peer,
                policy,
                &capability,
                &mut replay,
            ),
            Err(CertdChannelError::Replay)
        );
        let mut wrong = CertdReplayWindow::new();
        assert_eq!(
            decode_certd_channel_request(
                &encoded[..length],
                peer,
                policy,
                &make_capability(0x42),
                &mut wrong,
            ),
            Err(CertdChannelError::AuthenticationFailed)
        );
    }

    #[test]
    fn role_operation_confusion_and_mutation_fail_closed() {
        let peer = CertdPeerIdentity {
            uid: 21004,
            gid: 21903,
        };
        let request = CertdChannelRequest {
            role: CertdChannelRole::Acmed,
            operation: CertdChannelOperation::CreateCertificateSigningRequest,
            request_id: 9,
            peer,
            payload: b"canonical identifiers",
        };
        let capability = make_capability(0x51);
        let mut encoded = [0u8; 256];
        let length = encode_certd_channel_request(request, &capability, &mut encoded).unwrap();
        encoded[length - 1] ^= 1;
        assert!(matches!(
            decode_certd_channel_request(
                &encoded[..length],
                peer,
                CertdChannelPolicy {
                    role: CertdChannelRole::Acmed,
                    peer
                },
                &capability,
                &mut CertdReplayWindow::new(),
            ),
            Err(CertdChannelError::InvalidFrame)
        ));
        let gitd_request = CertdChannelRequest {
            role: CertdChannelRole::Gitd,
            ..request
        };
        assert_eq!(
            encode_certd_channel_request(gitd_request, &capability, &mut encoded),
            Err(CertdChannelError::UnauthorizedOperation)
        );
    }
    #[test]
    fn authenticated_acmed_signing_channel_cannot_publish_http01() {
        use crate::{
            AcmeJwsOperation, CertdJwsProtocolError, ConstrainedAcmeJwsRequest,
            decode_certd_jws_request, encode_certd_jws_request,
        };
        use mrml_acme::{AcmeUrl, LOCAL_ACCOUNT_URL, LOCAL_CHALLENGE_URL, ReplayNonce};
        use mrml_interface_certificate_challenge_v1 as abi;

        let peer = CertdPeerIdentity {
            uid: 21004,
            gid: 21004,
        };
        let role = CertdChannelRole::Acmed;
        let policy = CertdChannelPolicy { role, peer };
        let capability = make_capability(0x47);
        let mut replay = CertdReplayWindow::new();
        let mut frame = [0; 512];

        let signing = ConstrainedAcmeJwsRequest {
            operation: AcmeJwsOperation::Challenge,
            directory_generation: 1,
            account_generation: 2,
            account_identity: [3; 16],
            protected_url: AcmeUrl::parse(LOCAL_CHALLENGE_URL, false).unwrap(),
            nonce: ReplayNonce::parse("local-nonce-01").unwrap(),
            account_url: Some(AcmeUrl::parse(LOCAL_ACCOUNT_URL, false).unwrap()),
            payload: b"{}",
        };
        let mut jws_request = [0; 256];
        let jws_length = encode_certd_jws_request(&signing, &mut jws_request).unwrap();
        let request = CertdChannelRequest {
            role,
            operation: CertdChannelOperation::SignAcmeJws,
            request_id: 1,
            peer,
            payload: &jws_request[..jws_length],
        };
        let length = encode_certd_channel_request(request, &capability, &mut frame).unwrap();
        let authenticated =
            decode_certd_channel_request(&frame[..length], peer, policy, &capability, &mut replay)
                .unwrap();
        assert_eq!(authenticated, request);
        let parsed = decode_certd_jws_request(authenticated.payload, true).unwrap();
        assert_eq!(parsed.operation, AcmeJwsOperation::Challenge);
        assert_eq!(parsed.protected_url.as_str(), LOCAL_CHALLENGE_URL);

        let publication = abi::encode_prepare_request(abi::PrepareRequest {
            challenge_kind: abi::CHALLENGE_HTTP01,
            challenge_generation: 7,
            order_digest: abi::BorrowedReadView::within(0, 32, 512).unwrap(),
            authorization_digest: abi::BorrowedReadView::within(32, 32, 512).unwrap(),
            identifier: abi::BorrowedReadView::within(64, 11, 512).unwrap(),
            token: abi::BorrowedReadView::within(75, 11, 512).unwrap(),
            key_authorization_digest: abi::BorrowedReadView::within(86, 32, 512).unwrap(),
            not_before: 100,
            expires: 200,
            policy_generation: 5,
            output: abi::BorrowedWriteView::within(128, 128, 512).unwrap(),
        })
        .unwrap();
        assert!(abi::decode_prepare_request(&publication, 512).is_ok());

        let request = CertdChannelRequest {
            request_id: 2,
            payload: &publication,
            ..request
        };
        let length = encode_certd_channel_request(request, &capability, &mut frame).unwrap();
        let authenticated =
            decode_certd_channel_request(&frame[..length], peer, policy, &capability, &mut replay)
                .unwrap();
        assert_eq!(authenticated, request);
        assert_eq!(
            decode_certd_jws_request(authenticated.payload, true).err(),
            Some(CertdJwsProtocolError::InvalidFrame)
        );
    }

    #[test]
    fn concurrent_authenticated_frames_may_arrive_out_of_order_once() {
        let peer = CertdPeerIdentity {
            uid: 21001,
            gid: 21001,
        };
        let policy = CertdChannelPolicy {
            role: CertdChannelRole::Gitd,
            peer,
        };
        let capability = make_capability(0x63);
        let mut replay = CertdReplayWindow::new();
        for id in [102, 100, 101] {
            let request = CertdChannelRequest {
                role: CertdChannelRole::Gitd,
                operation: CertdChannelOperation::Health,
                request_id: id,
                peer,
                payload: &[],
            };
            let mut frame = [0; 256];
            let n = encode_certd_channel_request(request, &capability, &mut frame).unwrap();
            assert_eq!(
                decode_certd_channel_request(&frame[..n], peer, policy, &capability, &mut replay),
                Ok(request)
            );
            assert_eq!(
                decode_certd_channel_request(&frame[..n], peer, policy, &capability, &mut replay),
                Err(CertdChannelError::Replay)
            );
        }
    }

    #[test]
    fn replay_window_edges_large_jumps_and_exhaustion_are_bounded() {
        let mut replay = CertdReplayWindow::new();
        assert_eq!(replay.accept(0), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(100), Ok(()));
        assert_eq!(replay.accept(37), Ok(()));
        assert_eq!(replay.accept(36), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(164), Ok(()));
        assert_eq!(replay.accept(100), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(101), Ok(()));
        assert_eq!(replay.accept(u64::MAX), Ok(()));
        assert_eq!(replay.accept(u64::MAX - 63), Ok(()));
        assert_eq!(replay.accept(u64::MAX - 64), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(u64::MAX), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(1), Err(CertdChannelError::Replay));
    }

    #[test]
    fn unauthenticated_high_ids_do_not_advance_replay_window() {
        let peer = CertdPeerIdentity {
            uid: 21001,
            gid: 21001,
        };
        let policy = CertdChannelPolicy {
            role: CertdChannelRole::Gitd,
            peer,
        };
        let capability = make_capability(0x64);
        let mut replay = CertdReplayWindow::new();
        let request = CertdChannelRequest {
            role: CertdChannelRole::Gitd,
            operation: CertdChannelOperation::Health,
            request_id: u64::MAX,
            peer,
            payload: &[],
        };
        let mut frame = [0; 256];
        let n = encode_certd_channel_request(request, &capability, &mut frame).unwrap();
        assert!(
            decode_certd_channel_request(
                &frame[..n],
                peer,
                policy,
                &make_capability(0x65),
                &mut replay
            )
            .is_err()
        );
        assert!(
            decode_certd_channel_request(
                &frame[..n],
                CertdPeerIdentity { uid: 21002, ..peer },
                policy,
                &capability,
                &mut replay
            )
            .is_err()
        );
        assert!(
            decode_certd_channel_request(
                &frame[..n],
                peer,
                CertdChannelPolicy {
                    role: CertdChannelRole::Acmed,
                    peer
                },
                &capability,
                &mut replay
            )
            .is_err()
        );
        assert_eq!(replay.accept(1), Ok(()));
        assert_eq!(replay.accept(1), Err(CertdChannelError::Replay));
    }

    #[test]
    fn replay_bitmap_retains_every_position_across_small_advances() {
        let mut replay = CertdReplayWindow::new();
        for id in (1..=64).rev() {
            assert_eq!(replay.accept(id), Ok(()));
        }
        for id in 1..=64 {
            assert_eq!(replay.accept(id), Err(CertdChannelError::Replay));
        }
        assert_eq!(replay.accept(127), Ok(()));
        assert_eq!(replay.accept(64), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(65), Ok(()));
        assert_eq!(replay.accept(128), Ok(()));
        assert_eq!(replay.accept(65), Err(CertdChannelError::Replay));
        assert_eq!(replay.accept(66), Ok(()));
    }
}
