use super::*;
use mrml_certificate::{
    HostedRsaProviderChannel, RSA_PROVIDER_RESPONSE_BYTES, Rsa3072ProviderError,
    Rsa3072SigningProvider, RsaJwk, RsaProviderBinding, RsaProviderKeyRole, RsaProviderRequest,
    dispatch_rsa_provider_signature, encode_certd_account_key_request, encode_certd_jws_request,
    encode_certd_tls_key_request,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct FixtureKey {
    public: RsaJwk,
    private: [u8; RSA3072_SIGNATURE_BYTES],
}

impl Drop for FixtureKey {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.private);
    }
}

impl Rsa3072SigningProvider for FixtureKey {
    fn sign_pkcs1_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        mrml_crypto::rsa_pkcs1_sha256_sign_digest(
            self.public.modulus(),
            &self.private,
            digest,
            signature,
        )
        .map_err(|_| Rsa3072ProviderError::Unavailable)
    }

    fn sign_pss_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        let mut salt = [0; 32];
        mrml_runtime::fill_random(&mut salt).map_err(|_| Rsa3072ProviderError::Unavailable)?;
        mrml_crypto::rsa_pss_sha256_sign_digest(
            self.public.modulus(),
            &self.private,
            digest,
            &salt,
            signature,
        )
        .map_err(|_| Rsa3072ProviderError::Unavailable)
    }
}

fn fixture_key(root: &Path, index: usize) -> FixtureKey {
    let modulus = std::fs::read(root.join(format!("provider-{index}-modulus.bin"))).unwrap();
    let private = std::fs::read(root.join(format!("provider-{index}-test-d.bin")))
        .unwrap()
        .try_into()
        .unwrap();
    FixtureKey {
        public: RsaJwk::from_components(&modulus, &[1, 0, 1]).unwrap(),
        private,
    }
}

fn receive(
    state: &CertdHostedState,
    role: CertdChannelRole,
    operation: CertdChannelOperation,
    request: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut response = vec![0; MAX_CERTD_CHANNEL_PAYLOAD_BYTES];
    let length = dispatch_channel_request(state, role, operation, request, &mut response)?;
    response.truncate(length);
    Ok(response)
}

fn tls_request(generation: u64, transcript: [u8; 32], scheme: u16) -> Vec<u8> {
    let mut request = CERTIFICATE_VERIFY_REQUEST_MAGIC.to_vec();
    request.extend_from_slice(&generation.to_be_bytes());
    request.extend_from_slice(&scheme.to_be_bytes());
    request.extend_from_slice(&transcript);
    request.extend_from_slice(&41u64.to_be_bytes());
    request
}

fn verify_signing(state: &CertdHostedState, generation: u64, root: &Path, filename: &str) {
    let transcript = [generation as u8; 32];
    let scheme = mrml_tls::RSA_PSS_RSAE_SHA256;
    let signature = receive(
        state,
        CertdChannelRole::Gitd,
        CertdChannelOperation::SignTls13CertificateVerify,
        &tls_request(generation, transcript, scheme),
    )
    .unwrap();
    assert_eq!(&signature[..8], CERTIFICATE_VERIFY_RESPONSE_MAGIC);
    assert_eq!(&signature[8..16], &generation.to_be_bytes());
    assert_eq!(&signature[16..18], &scheme.to_be_bytes());
    assert_eq!(&signature[18..26], &41u64.to_be_bytes());
    assert_eq!(signature.len(), 28 + RSA3072_SIGNATURE_BYTES);
    let chain = PemCertificateChain::parse(&std::fs::read(root.join(filename)).unwrap()).unwrap();
    let leaf = Certificate::parse(chain.certificate(0).unwrap()).unwrap();
    leaf.verify_tls13_server_certificate_verify(&transcript, scheme, &signature[28..])
        .unwrap();
    assert!(
        leaf.verify_tls13_server_certificate_verify(&[0xff; 32], scheme, &signature[28..])
            .is_err()
    );
}

fn build_candidate(
    config: CertdConfig,
    root: &Path,
    filename: &str,
) -> (
    Vec<u8>,
    [u8; mrml_certificate::CERTD_ACTIVATION_REQUEST_BYTES],
) {
    let chain = PemCertificateChain::parse(&std::fs::read(root.join(filename)).unwrap()).unwrap();
    let activation = CertdActivationRequest {
        identity: config.identity,
        directory_generation: config.directory_generation,
        account_generation: config.account_generation,
        key_generation: config.key_generation,
        identity_generation: config.key_generation,
        policy_generation: config.policy_generation,
        chain_digest: chain.chain_digest(),
        request_digest: [0; 32],
    };
    let mut request = vec![0; MAX_CERTD_CHANNEL_PAYLOAD_BYTES];
    let length = encode_certd_candidate_request(
        &mrml_certificate::CertdCandidateRequest {
            identity: activation.identity,
            directory_generation: activation.directory_generation,
            account_generation: activation.account_generation,
            key_generation: activation.key_generation,
            identity_generation: activation.identity_generation,
            policy_generation: activation.policy_generation,
            order_url_digest: Sha256::digest(&activation.key_generation.to_be_bytes()),
            profile: config.certificate_profile,
            chain,
        },
        &mut request,
    )
    .unwrap();
    request.truncate(length);
    let activation = CertdActivationRequest {
        request_digest: Sha256::digest(&request),
        ..activation
    };
    let mut output = [0; mrml_certificate::CERTD_ACTIVATION_REQUEST_BYTES];
    activation.encode(&mut output).unwrap();
    (request, output)
}

#[test]
#[ignore = "uses an explicit private-directory fixture CA and independently issued local certificates"]
fn hosted_provider_preserves_one_key_binding_through_issuance_renewal_and_gitd() {
    let root = PathBuf::from(std::env::var_os("MRML_CERTD_HOSTED_RSA_FIXTURE").unwrap());
    let metadata = std::fs::metadata(&root).unwrap();
    let peer = CertdPeerIdentity {
        uid: metadata.uid(),
        gid: metadata.gid(),
    };
    let root_bytes = std::fs::read(root.join("git-root.pem")).unwrap();
    let mut config = parse_certd_config(&format!(
        r#"{{"directory_url":"https://local-ca.invalid/acme/directory","directory_generation":1,"directory_class":"local-test","production_enabled":false,"account_identity":"11111111111111111111111111111111","account_generation":1,"identity":"22222222222222222222222222222222","key_generation":1,"policy_generation":1,"identifiers":["git.example"],"wildcard_enabled":false,"key_algorithm":"RSA-3072","rsa_signing_provider":{{"uid":{},"gid":{}}},"trust_store_sha256":"1111111111111111111111111111111111111111111111111111111111111111","maximum_validity_seconds":604800,"minimum_remaining_lifetime_seconds":3600,"maximum_chain_length":3,"certificate_profile":"classic"}}"#,
        peer.uid, peer.gid,
    )).unwrap();
    config.trust_store_sha256 = Sha256::digest(&root_bytes);
    let fixture_state = root.join(format!("certd-stage-{}", std::process::id()));
    std::fs::create_dir(&fixture_state).unwrap();
    let bindings_root = fixture_state.join("refs");
    let publication_root = fixture_state.join("publications");
    std::fs::create_dir(&bindings_root).unwrap();
    std::fs::create_dir(&publication_root).unwrap();

    let fixture_keys = [
        fixture_key(&root, 0),
        fixture_key(&root, 1),
        fixture_key(&root, 2),
    ];
    let bindings = [
        RsaProviderBinding {
            role: RsaProviderKeyRole::Account,
            object: config.account_identity,
            key_generation: 1,
            policy_generation: config.directory_generation,
            scope_digest: directory_binding(config),
            public_key: fixture_keys[0].public,
        },
        RsaProviderBinding {
            role: RsaProviderKeyRole::Certificate,
            object: config.identity,
            key_generation: 1,
            policy_generation: config.policy_generation,
            scope_digest: config.identifier_set_digest,
            public_key: fixture_keys[1].public,
        },
        RsaProviderBinding {
            role: RsaProviderKeyRole::Certificate,
            object: config.identity,
            key_generation: 2,
            policy_generation: config.policy_generation,
            scope_digest: config.identifier_set_digest,
            public_key: fixture_keys[2].public,
        },
    ];
    let socket = fixture_state.join("provider.sock");
    let policy = CertdChannelPolicy {
        role: CertdChannelRole::RsaProvider,
        peer,
    };
    let listener = UnixCertdListener::bind(&socket, 0o600, policy).unwrap();
    let channel = HostedRsaProviderChannel::new(
        &socket,
        peer,
        peer,
        CertdChannelCapability::new([0x51; 32]).unwrap(),
    )
    .unwrap();
    assert!(
        HostedSigningKeys::load_from(config, &bindings_root, peer.uid, None)
            .is_err()
    );
    assert!(
        HostedSigningKeys::load_from(
            config,
            &bindings_root,
            peer.uid,
            Some(&channel)
        )
        .is_err()
    );
    let account_ref = bindings_root.join(format!(
        "rsa-1-{}-{:016x}.ref",
        hex(&config.account_identity),
        1
    ));
    let mut wrong_policy = bindings[0];
    wrong_policy.policy_generation += 1;
    std::fs::write(&account_ref, wrong_policy.encode().unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&account_ref, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(
        HostedSigningKeys::load_from(
            config,
            &bindings_root,
            peer.uid,
            Some(&channel)
        )
        .is_err()
    );
    std::fs::remove_file(account_ref).unwrap();
    for binding in &bindings {
        let path = bindings_root.join(format!(
            "rsa-{}-{}-{:016x}.ref",
            binding.role as u8,
            hex(&binding.object),
            binding.key_generation
        ));
        std::fs::write(&path, binding.encode().unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let mut rollover = config;
    rollover.account_generation = 2;
    let repeated = RsaProviderBinding {
        key_generation: 2,
        ..bindings[0]
    };
    let repeated_ref = bindings_root.join(format!(
        "rsa-1-{}-{:016x}.ref",
        hex(&repeated.object),
        repeated.key_generation
    ));
    std::fs::write(&repeated_ref, repeated.encode().unwrap()).unwrap();
    std::fs::set_permissions(&repeated_ref, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(matches!(
        HostedSigningKeys::load_from(rollover, &bindings_root, peer.uid, Some(&channel)),
        Err("RSA key reused across roles or generations")
    ));
    std::fs::remove_file(repeated_ref).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let substitute_signer = Arc::new(AtomicBool::new(false));
    let substitute_on_server = Arc::clone(&substitute_signer);
    let provider = std::thread::spawn(move || {
        let mut fixture_keys = fixture_keys;
        let capability = CertdChannelCapability::new([0x51; 32]).unwrap();
        let mut replay = CertdReplayWindow::new();
        let mut input = vec![0; MAX_FRAME_BYTES];
        let mut output = vec![0; MAX_FRAME_BYTES];
        let mut signature = [0; RSA_PROVIDER_RESPONSE_BYTES];
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut calls = 0;
        while !stop_server.load(Ordering::Acquire) && Instant::now() < deadline {
            let mut session = match listener.try_accept() {
                Ok(value) => value,
                Err(mrml_certificate::UnixCertdChannelError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(error) => panic!("unexpected provider accept: {error:?}"),
            };
            let length = session.read_frame(&mut input).unwrap();
            let request = decode_certd_channel_request(
                &input[..length],
                session.observed_peer(),
                policy,
                &capability,
                &mut replay,
            )
            .unwrap();
            let decoded = RsaProviderRequest::decode(request.payload).unwrap();
            let index = bindings
                .iter()
                .position(|binding| *binding == decoded.binding)
                .unwrap();
            let signing_index = if substitute_on_server.load(Ordering::Acquire) {
                (index + 1) % bindings.len()
            } else {
                index
            };
            dispatch_rsa_provider_signature(
                request.payload,
                &bindings[index],
                &mut fixture_keys[signing_index],
                &mut signature,
            )
            .unwrap();
            let size = encode_certd_channel_request(
                CertdChannelRequest {
                    peer,
                    payload: &signature,
                    ..request
                },
                &capability,
                &mut output,
            )
            .unwrap();
            session.write_frame(&output[..size]).unwrap();
            calls += 1;
        }
        calls
    });
    let reopen = |config| {
        let keys = HostedSigningKeys::load_from(
            config,
            &bindings_root,
            peer.uid,
            Some(&channel),
        )
        .unwrap();
        CertdHostedState {
            config,
            account_key: Mutex::new(keys.account),
            certificate_keys: Mutex::new(keys.certificates),
            trust_roots: PemCertificateChain::parse(&root_bytes).unwrap(),
            candidate: Mutex::new(None),
            durable_authenticator: Mutex::new(HmacSha256DurableAuthenticator::new([0x67; 32])),
            durable_state: Mutex::new(
                HostedDurableStateStore::open(&fixture_state.join("state")).unwrap(),
            ),
            publication: PublicationFiles {
                root: publication_root.clone(),
                owner_uid: peer.uid,
            },
        }
    };
    let state = reopen(config);
    let account_request = encode_certd_account_key_request(CertdAccountKeyRequest {
        account_identity: config.account_identity,
        directory_generation: config.directory_generation,
        account_generation: config.account_generation,
    })
    .unwrap();
    let public = receive(
        &state,
        CertdChannelRole::Acmed,
        CertdChannelOperation::GetAcmeAccountPublicIdentity,
        &account_request,
    )
    .unwrap();
    assert!(
        mrml_certificate::CertdPublicKey::decode(&public).unwrap()
            == mrml_certificate::CertdPublicKey::Rsa3072(bindings[0].public_key)
    );
    let mut jws = vec![0; MAX_CERTD_CHANNEL_PAYLOAD_BYTES];
    let account_url = mrml_acme::AcmeUrl::parse("https://local-ca.invalid/acme/acct/1", false)
        .unwrap();
    let mut request = mrml_certificate::ConstrainedAcmeJwsRequest {
        operation: AcmeJwsOperation::NewOrder,
        account_identity: config.account_identity,
        directory_generation: 1,
        account_generation: 1,
        protected_url: mrml_acme::AcmeUrl::parse("https://local-ca.invalid/acme/new-order", false)
            .unwrap(),
        nonce: mrml_acme::ReplayNonce::parse("fixture-nonce-1").unwrap(),
        account_url: Some(account_url),
        payload: br#"{"identifiers":[{"type":"dns","value":"git.example"}],"profile":"classic"}"#,
    };
    let length = encode_certd_jws_request(&request, &mut jws).unwrap();
    assert!(
        receive(
            &state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::SignAcmeJws,
            &jws[..length]
        )
        .is_ok()
    );
    request.operation = AcmeJwsOperation::KeyChange;
    let length = encode_certd_jws_request(&request, &mut jws).unwrap();
    for operation in [
        CertdChannelOperation::SignAcmeJws,
        CertdChannelOperation::CreateAccountRolloverInnerJws,
    ] {
        assert!(receive(&state, CertdChannelRole::Acmed, operation, &jws[..length]).is_err());
    }
    let wrong = build_candidate(config, &root, "git-renewed.pem").0;
    assert!(
        receive(
            &state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::StageCertificateCandidate,
            &wrong
        )
        .is_err()
    );

    let issue = |state: &CertdHostedState, binding: RsaProviderBinding, filename: &str| {
        let config = state.config;
        let request = encode_certd_tls_key_request(CertdTlsKeyRequest {
            identity: config.identity,
            key_generation: config.key_generation,
            policy_generation: config.policy_generation,
            identifier_set_digest: config.identifier_set_digest,
        })
        .unwrap();
        let key_response = receive(
            state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::CreateTlsKeyGeneration,
            &request,
        )
        .unwrap();
        assert!(
            mrml_certificate::CertdPublicKey::decode_tls_response(&key_response).unwrap()
                == mrml_certificate::CertdPublicKey::Rsa3072(binding.public_key)
        );
        let csr = receive(
            state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::CreateCertificateSigningRequest,
            &request,
        )
        .unwrap();
        std::fs::write(
            root.join(format!("hosted-csr-{}.der", config.key_generation)),
            csr,
        )
        .unwrap();
        let (candidate, activation) = build_candidate(config, &root, filename);
        receive(
            state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::StageCertificateCandidate,
            &candidate,
        )
        .unwrap();
        activation
    };
    let activate = |state: &CertdHostedState, request: &[u8]| {
        receive(
            state,
            CertdChannelRole::Acmed,
            CertdChannelOperation::ActivateCertificateGeneration,
            request,
        )
        .unwrap();
    };
    let first = issue(&state, bindings[1], "git-leaf.pem");
    assert!(
        receive(
            &state,
            CertdChannelRole::Gitd,
            CertdChannelOperation::Health,
            b""
        )
        .is_err()
    );
    activate(&state, &first);
    verify_signing(&state, 1, &root, "git-leaf.pem");
    substitute_signer.store(true, Ordering::Release);
    assert!(
        receive(
            &state,
            CertdChannelRole::Gitd,
            CertdChannelOperation::SignTls13CertificateVerify,
            &tls_request(1, [1; 32], mrml_tls::RSA_PSS_RSAE_SHA256),
        )
        .is_err()
    );
    substitute_signer.store(false, Ordering::Release);
    drop(state);

    config.key_generation = 2;
    let renewal = reopen(config);
    verify_signing(&renewal, 1, &root, "git-leaf.pem");
    let second = issue(&renewal, bindings[2], "git-renewed.pem");
    verify_signing(&renewal, 1, &root, "git-leaf.pem");
    activate(&renewal, &second);
    assert!(
        receive(
            &renewal,
            CertdChannelRole::Gitd,
            CertdChannelOperation::SignTls13CertificateVerify,
            &tls_request(1, [1; 32], mrml_tls::RSA_PSS_RSAE_SHA256)
        )
        .is_err()
    );
    assert!(
        receive(
            &renewal,
            CertdChannelRole::Gitd,
            CertdChannelOperation::SignTls13CertificateVerify,
            &tls_request(2, [2; 32], 0x0403)
        )
        .is_err()
    );
    verify_signing(&renewal, 2, &root, "git-renewed.pem");
    stop.store(true, Ordering::Release);
    assert!(provider.join().unwrap() >= 15);
    assert!(
        receive(
            &renewal,
            CertdChannelRole::Gitd,
            CertdChannelOperation::SignTls13CertificateVerify,
            &tls_request(2, [2; 32], mrml_tls::RSA_PSS_RSAE_SHA256)
        )
        .is_err()
    );
}
