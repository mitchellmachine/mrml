use super::*;
use mrml_certificate::{
    ApprovedTls13CertificateVerify, CERTD_CHANNEL_HEADER_BYTES, CertdChannelCapability,
    CertdChannelOperation, CertdChannelPolicy, CertdChannelRequest, CertdChannelRole,
    CertdPeerIdentity, CertdReplayWindow, CertificateRsaSigningKey,
    MAX_CERTD_CHANNEL_PAYLOAD_BYTES, PemCertificateChain, RSA3072_SIGNATURE_BYTES,
    Rsa3072ProviderError, Rsa3072SigningProvider, TlsIdentityId, TlsKeyIdentity, TlsSigningRoute,
    UnixCertdChannelError, UnixCertdListener, decode_certd_channel_request,
    encode_certd_channel_request,
};
use mrml_tls::{TlsClientStream, TlsServerStream};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub(crate) struct FixtureSigner {
    modulus: [u8; RSA3072_SIGNATURE_BYTES],
    private_exponent: [u8; RSA3072_SIGNATURE_BYTES],
}

impl FixtureSigner {
    pub(crate) fn load(directory: &std::path::Path) -> Self {
        Self {
            modulus: fs::read(directory.join("fixture-modulus.bin"))
                .unwrap()
                .try_into()
                .unwrap(),
            private_exponent: fs::read(directory.join("fixture-private.bin"))
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }
}

impl Rsa3072SigningProvider for FixtureSigner {
    fn sign_pkcs1_sha256(
        &mut self,
        _: &[u8; 32],
        _: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        Err(Rsa3072ProviderError::Unavailable)
    }

    fn sign_pss_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        let mut salt = [0; 32];
        mrml_runtime::fill_random(&mut salt).map_err(|_| Rsa3072ProviderError::Unavailable)?;
        mrml_crypto::rsa_pss_sha256_sign_digest(
            &self.modulus,
            &self.private_exponent,
            digest,
            &salt,
            signature,
        )
        .map_err(|_| Rsa3072ProviderError::Unavailable)
    }
}

impl Drop for FixtureSigner {
    fn drop(&mut self) {
        mrml_crypto::erase_secret_bytes(&mut self.private_exponent);
    }
}

#[test]
#[ignore = "requires an isolated RSA test CA, CSR-issued leaf, and synthetic key"]
fn rsa_leaf_uses_authenticated_certd_route_for_gitd_handshake() {
    let directory = PathBuf::from(
        std::env::var_os("MRML_GITD_RSA_FIXTURE_ROOT").expect("explicit local fixture directory"),
    );
    let leaf =
        PemCertificateChain::parse(&fs::read(directory.join("git-leaf.pem")).unwrap()).unwrap();
    let root =
        PemCertificateChain::parse(&fs::read(directory.join("git-root.pem")).unwrap()).unwrap();
    let leaf_der = leaf.certificate(0).unwrap();
    let rsa_leaf = Certificate::parse(leaf_der).unwrap();
    let leaf_digest = Sha256::digest(leaf_der);
    let mut snapshot = GitdIdentitySnapshot {
        server_name: "git.example".into(),
        identity_generation: 7,
        certificate_chain: vec![leaf_der.to_vec(), root.certificate(0).unwrap().to_vec()],
        leaf_spki_sha256: rsa_leaf.spki_sha256(),
        not_before_unix_seconds: rsa_leaf.not_before(),
        not_after_unix_seconds: rsa_leaf.not_after(),
        signature_schemes: vec![RSA_PSS_RSAE_SHA256],
        publication_digest: [0; 32],
    };
    snapshot.publication_digest = publication_digest(&snapshot).unwrap();
    let validated = validate_identity_snapshot(snapshot.clone(), None).unwrap();
    let mut wrong_scheme = snapshot;
    wrong_scheme.signature_schemes = vec![RSA_PSS_RSAE_SHA256, 0xffff];
    wrong_scheme.publication_digest = publication_digest(&wrong_scheme).unwrap();
    assert!(matches!(
        validate_identity_snapshot(wrong_scheme, None),
        Err(GitdIdentityValidationError::Algorithm)
    ));

    let fixture = FixtureSigner::load(&directory);
    let public = mrml_certificate::RsaJwk::from_components(&fixture.modulus, &[1, 0, 1]).unwrap();
    let route = TlsSigningRoute {
        identity: TlsIdentityId([1; 16]),
        identity_generation: 7,
        key_identity: TlsKeyIdentity([0; 32]),
        route_generation: 8,
        capability_id: [2; 16],
    };
    let mut signer = CertificateRsaSigningKey::new(public, fixture, route, 9, 10, [3; 32]).unwrap();
    let metadata = fs::metadata(&directory).unwrap();
    let peer = CertdPeerIdentity {
        uid: metadata.uid(),
        gid: metadata.gid(),
    };
    let socket = directory.join("rsa-certd-test.sock");
    let policy = CertdChannelPolicy {
        role: CertdChannelRole::Gitd,
        peer,
    };
    let listener = UnixCertdListener::bind(&socket, 0o600, policy).unwrap();
    let capability = CertdChannelCapability::new([0x63; 32]).unwrap();
    let mut client = GitdCertdChannelClient::new(&socket, capability, peer, peer, 100).unwrap();
    let certd = std::thread::spawn(move || {
        let capability = CertdChannelCapability::new([0x63; 32]).unwrap();
        let mut replay = CertdReplayWindow::new();
        let mut frame = vec![0; CERTD_CHANNEL_HEADER_BYTES + MAX_CERTD_CHANNEL_PAYLOAD_BYTES];
        let mut digests = [[0; 32]; 3];
        let deadline = Instant::now() + Duration::from_secs(8);
        for (offset, digest) in digests.iter_mut().enumerate() {
            let mut session = loop {
                match listener.try_accept() {
                    Ok(value) => break value,
                    Err(UnixCertdChannelError::WouldBlock) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("local certd request unavailable: {error:?}"),
                }
            };
            let length = session.read_frame(&mut frame).unwrap();
            let request = decode_certd_channel_request(
                &frame[..length],
                session.observed_peer(),
                policy,
                &capability,
                &mut replay,
            )
            .unwrap();
            assert_eq!(
                request.operation,
                CertdChannelOperation::SignTls13CertificateVerify
            );
            assert_eq!(request.payload.len(), 58);
            assert_eq!(&request.payload[..8], b"MRGSGN01");
            assert_eq!(&request.payload[8..16], &7u64.to_be_bytes());
            assert_eq!(&request.payload[16..18], &RSA_PSS_RSAE_SHA256.to_be_bytes());
            digest.copy_from_slice(&request.payload[18..50]);
            assert_eq!(
                &request.payload[50..58],
                &(11 + offset as u64).to_be_bytes()
            );
            let id = request.request_id;
            let mut signature = [0; RSA3072_SIGNATURE_BYTES];
            signer
                .sign_tls13_certificate_verify(
                    &ApprovedTls13CertificateVerify::new(*digest, signer.route()),
                    &mut signature,
                )
                .unwrap();
            let mut payload = b"MRGSGS01".to_vec();
            payload.extend_from_slice(&7u64.to_be_bytes());
            payload.extend_from_slice(&RSA_PSS_RSAE_SHA256.to_be_bytes());
            payload.extend_from_slice(&(11 + offset as u64).to_be_bytes());
            payload.extend_from_slice(&(signature.len() as u16).to_be_bytes());
            payload.extend_from_slice(&signature);
            let length = encode_certd_channel_request(
                CertdChannelRequest {
                    role: CertdChannelRole::Gitd,
                    operation: CertdChannelOperation::SignTls13CertificateVerify,
                    request_id: id,
                    peer,
                    payload: &payload,
                },
                &capability,
                &mut frame,
            )
            .unwrap();
            session.write_frame(&frame[..length]).unwrap();
        }
        digests
    });

    prove_identity_signing_route(&mut client, &validated, 11).unwrap();
    let tls_config = crate::build_certd_tls_server_config(validated, client, 12).unwrap();
    let listener = mrml_runtime::TcpListener::bind([127, 0, 0, 1], 0).unwrap();
    let port = listener.local_port().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &tls_config).unwrap();
            assert_eq!(tls.negotiated_protocol(), Some("h2"));
            tls.write_all(b"gitd").unwrap();
        }
    });
    let mut client =
        TlsClientStream::connect_resolved_with_alpn("git.example", [127, 0, 0, 1], port, &["h2"])
            .unwrap();
    assert_eq!(client.verified_peer_leaf_sha256(), Some(&leaf_digest));
    assert_eq!(client.negotiated_protocol(), Some("h2"));
    let mut received = [0; 4];
    assert_eq!(client.read(&mut received).unwrap(), received.len());
    assert_eq!(&received, b"gitd");
    let mut second =
        TlsClientStream::connect_resolved_with_alpn("git.example", [127, 0, 0, 1], port, &["h2"])
            .unwrap();
    assert_eq!(second.verified_peer_leaf_sha256(), Some(&leaf_digest));
    assert_eq!(second.negotiated_protocol(), Some("h2"));
    let mut received = [0; 4];
    assert_eq!(second.read(&mut received).unwrap(), received.len());
    assert_eq!(&received, b"gitd");
    server.join().unwrap();
    let [proof, ordinary, second] = certd.join().unwrap();
    assert_ne!(proof, ordinary);
    assert_ne!(ordinary, second);
}
