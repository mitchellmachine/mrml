extern crate std;

use super::*;
use crate::{TlsIdentityId, certd_identifier_set_digest};
use mrml_acme::{
    AccountCreateBuffers, AccountLifecycle, AccountPolicy, AcmeExchange, AcmeUrl, CaClass,
    DeterministicAcmeAuthority, FirstPartyRsaJwsVerifier, LOCAL_ACCOUNT_URL, LOCAL_DIRECTORY_URL,
    LocalAuthorityFault, OwnerTermsApproval, ProtectedKey, account_contacts_digest,
    execute_prepared_account_create, execute_prepared_account_rollover, fetch_directory, post_jws,
    write_rsa_tls_alpn01_certificate,
};

#[path = "test_key.rs"]
mod test_key;

pub(crate) use test_key::{FixtureKey, fixture_key};

fn terms_policy(directory: &mrml_acme::AcmeDirectory) -> (OwnerTermsApproval, AccountPolicy) {
    (
        OwnerTermsApproval::new(
            directory.generation,
            &directory.terms_of_service.unwrap(),
            b"fixture",
        ),
        AccountPolicy {
            ca_class: CaClass::Staging,
            policy_generation: 4,
            contact_digest: account_contacts_digest(&[]).unwrap(),
        },
    )
}

#[test]
fn rsa_account_creation_and_renewal_order_use_the_exact_generation_and_reset_nonce() {
    let key = fixture_key(0);
    let public = key.public;
    let url = AcmeUrl::parse(LOCAL_DIRECTORY_URL, false).unwrap();
    let mut exchange = AcmeExchange::new(1, url);
    let mut authority = DeterministicAcmeAuthority::new(FirstPartyRsaJwsVerifier, public);
    let mut response = std::vec![0; 65_536];
    let mut jws = std::vec![0; 49_152];
    let mut payload = [0; 8192];
    let directory = fetch_directory(&url, 1, &mut exchange, &mut authority, &mut response).unwrap();
    let (terms, policy) = terms_policy(&directory);
    let (mut state, receipt) =
        AccountLifecycle::prepare_create(&directory, policy, &public, Some(&terms), false).unwrap();
    authority.inject(LocalAuthorityFault::BadNonceOnce);
    let mut signer = AccountRsaSigningKey::new(public, key, 1, 0).unwrap();
    let account = execute_prepared_account_create(
        &mut state,
        receipt,
        &directory,
        &[],
        None,
        &public,
        &mut exchange,
        &mut authority,
        &mut signer,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("RSA account creation failed"));
    assert_eq!(account.as_str(), LOCAL_ACCOUNT_URL);
    assert_eq!(state.generation, 1);
    assert!(state.key == public.thumbprint().unwrap());

    let mut renewal =
        AccountRsaSigningKey::new(public, fixture_key(0), 1, state.generation).unwrap();
    let order = post_jws(
        &mut exchange,
        &mut authority,
        &directory.new_nonce,
        &directory.new_order,
        ProtectedKey::Kid(&account),
        br#"{"identifiers":[{"type":"dns","value":"git.example"}],"profile":"classic","replaces":"AQID.AQ"}"#,
        state.generation,
        &mut renewal,
        &mut response,
        &mut jws,
    )
    .unwrap();
    assert_eq!(order.metadata.status, 201);
}

#[test]
fn account_rollover_retires_the_previous_rsa_key() {
    let old_key = fixture_key(2);
    let old_public = old_key.public;
    let mut old_signer = AccountRsaSigningKey::new(old_public, old_key, 1, 0).unwrap();
    let key = fixture_key(0);
    let new_public = key.public;
    let url = AcmeUrl::parse(LOCAL_DIRECTORY_URL, false).unwrap();
    let mut exchange = AcmeExchange::new(1, url);
    let mut authority = DeterministicAcmeAuthority::new(FirstPartyRsaJwsVerifier, old_public);
    let mut response = std::vec![0; 65_536];
    let mut jws = std::vec![0; 49_152];
    let mut payload = [0; 8192];
    let directory = fetch_directory(&url, 1, &mut exchange, &mut authority, &mut response).unwrap();
    let (terms, policy) = terms_policy(&directory);
    let (mut state, receipt) =
        AccountLifecycle::prepare_create(&directory, policy, &old_public, Some(&terms), false)
            .unwrap();
    let account = execute_prepared_account_create(
        &mut state,
        receipt,
        &directory,
        &[],
        None,
        &old_public,
        &mut exchange,
        &mut authority,
        &mut old_signer,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("fixture account creation failed"));

    old_signer.authorize_generation(1, 1);
    let mut replacement = AccountRsaSigningKey::new(new_public, key, 1, 1).unwrap();
    let rollover = state.prepare_rollover(&new_public, 5).unwrap();
    execute_prepared_account_rollover(
        &mut state,
        rollover,
        &directory,
        &old_public,
        &new_public,
        &mut old_signer,
        &mut replacement,
        &mut exchange,
        &mut authority,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("RSA account rollover failed"));
    assert_eq!(state.generation, 2);
    assert!(state.key == new_public.thumbprint().unwrap());
    assert!(authority.account_key() == new_public.into());
    // Use the current generation to let the authority reject the retired key.
    old_signer.authorize_generation(1, 2);
    assert!(
        post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &account,
            ProtectedKey::Kid(&account),
            b"",
            2,
            &mut old_signer,
            &mut response,
            &mut jws,
        )
        .is_err()
    );
}

#[test]
fn rollover_recovery_restores_the_account_after_a_committed_response_loss() {
    let recovered = recover_rollover_fixture(
        LocalAuthorityFault::DropKeyChangeAfterCommitOnce,
        false,
        None,
    )
    .unwrap();
    assert_eq!(recovered.account.generation, 2);
    assert_eq!(
        recovered.account.account_url.unwrap().as_str(),
        LOCAL_ACCOUNT_URL
    );
}

#[test]
fn rollover_recovery_refuses_an_unregistered_replacement_key() {
    assert!(
        recover_rollover_fixture(
            LocalAuthorityFault::DropKeyChangeBeforeCommitOnce,
            false,
            None,
        )
        .is_none()
    );
}

#[test]
fn rollover_recovery_refuses_a_different_same_origin_account() {
    assert!(
        recover_rollover_fixture(
            LocalAuthorityFault::DropKeyChangeAfterCommitOnce,
            true,
            None,
        )
        .is_none()
    );
}

struct RecoveredRsaFixture {
    account: AccountLifecycle,
    directory: mrml_acme::AcmeDirectory,
    exchange: AcmeExchange,
    authority: DeterministicAcmeAuthority<FirstPartyRsaJwsVerifier>,
    signer: AccountRsaSigningKey<FixtureKey>,
}

fn recover_rollover_fixture(
    drop: LocalAuthorityFault,
    wrong_location: bool,
    certificate: Option<&'static str>,
) -> Option<RecoveredRsaFixture> {
    use mrml_acme::{AccountRecoveryError, AccountRolloverFailure, confirm_account_rollover};

    let old_key = fixture_key(2);
    let old_public = old_key.public;
    let mut old_signer = AccountRsaSigningKey::new(old_public, old_key, 1, 0).unwrap();
    let replacement_key = fixture_key(0);
    let new_public = replacement_key.public;
    let directory_url = AcmeUrl::parse(LOCAL_DIRECTORY_URL, false).unwrap();
    let mut exchange = AcmeExchange::new(1, directory_url);
    let mut authority = DeterministicAcmeAuthority::new(FirstPartyRsaJwsVerifier, old_public);
    if let Some(certificate) = certificate {
        authority = authority
            .with_certificate(certificate)
            .with_challenge(mrml_acme::LocalAuthorityChallenge::TlsAlpn01);
    }
    let mut response = std::vec![0; 65_536];
    let mut jws = std::vec![0; 49_152];
    let mut payload = [0; 8192];
    let directory = fetch_directory(
        &directory_url,
        1,
        &mut exchange,
        &mut authority,
        &mut response,
    )
    .unwrap();
    let (terms, policy) = terms_policy(&directory);
    let (mut account, prepared) =
        AccountLifecycle::prepare_create(&directory, policy, &old_public, Some(&terms), false)
            .unwrap();
    let original_url = execute_prepared_account_create(
        &mut account,
        prepared,
        &directory,
        &[],
        None,
        &old_public,
        &mut exchange,
        &mut authority,
        &mut old_signer,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("fixture account creation failed"));

    let replacement_generation = 2;
    let replacement_thumbprint = new_public.thumbprint().unwrap();
    let prepared = account.prepare_rollover(&new_public, 5).unwrap();
    authority.inject(drop);
    old_signer.authorize_generation(1, 1);
    let mut replacement = AccountRsaSigningKey::new(new_public, replacement_key, 1, 1).unwrap();
    let outcome = execute_prepared_account_rollover(
        &mut account,
        prepared,
        &directory,
        &old_public,
        &new_public,
        &mut old_signer,
        &mut replacement,
        &mut exchange,
        &mut authority,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    );
    assert!(matches!(outcome, Err(AccountRolloverFailure::Uncertain(_))));
    assert_eq!(account.generation, 1);
    if wrong_location {
        authority.inject(LocalAuthorityFault::DifferentExistingAccountLocationOnce);
    }

    // Start a fresh exchange and signer using the persisted replacement binding.
    let mut exchange = AcmeExchange::new(1, directory_url);
    let mut renewal =
        AccountRsaSigningKey::new(new_public, fixture_key(0), 1, replacement_generation).unwrap();
    let confirmation = confirm_account_rollover(
        &directory,
        &original_url,
        replacement_generation,
        policy.contact_digest,
        replacement_thumbprint,
        &new_public,
        &mut exchange,
        &mut authority,
        &mut renewal,
        &mut response,
        &mut jws,
    );
    if drop == LocalAuthorityFault::DropKeyChangeBeforeCommitOnce {
        assert!(
            matches!(confirmation, Err(AccountRecoveryError::Server(problem))
            if problem.problem_type.as_str() == "urn:ietf:params:acme:error:accountDoesNotExist")
        );
        assert!(authority.account_key() == old_public.into());
        return None;
    }
    assert!(authority.account_key() == new_public.into());
    if wrong_location {
        assert!(matches!(
            confirmation,
            Err(AccountRecoveryError::PreparedMismatch)
        ));
        return None;
    }
    assert!(confirmation.is_ok());

    let recovered = AccountLifecycle::restore_active(
        &directory,
        policy.ca_class,
        replacement_generation,
        5,
        original_url,
        &new_public,
        policy.contact_digest,
    )
    .unwrap();
    Some(RecoveredRsaFixture {
        account: recovered,
        directory,
        exchange,
        authority,
        signer: renewal,
    })
}

#[test]
fn rsa_csr_challenge_and_tls_signature_bind_distinct_authority() {
    let name = DnsIdentifier::parse("git.example", false).unwrap();
    let wrong_name = DnsIdentifier::parse("other.example", false).unwrap();
    let key = fixture_key(1);
    let public = key.public;
    let route = TlsSigningRoute {
        identity: TlsIdentityId([1; 16]),
        identity_generation: 2,
        key_identity: TlsKeyIdentity([0; 32]),
        route_generation: 4,
        capability_id: [5; 16],
    };
    let mut key = CertificateRsaSigningKey::new(
        public,
        key,
        route,
        3,
        5,
        certd_identifier_set_digest(&[Some(name)]),
    )
    .unwrap();
    let mut csr = [0; mrml_acme::MAX_CSR_BYTES];
    assert_eq!(
        key.write_configured_dns_csr(&[wrong_name], false, &mut csr),
        Err(CsrError::SigningUnavailable)
    );
    let csr = key
        .write_configured_dns_csr(&[name], false, &mut csr)
        .unwrap();

    let challenge = fixture_key(2);
    let challenge_public = challenge.public;
    assert_ne!(challenge_public.modulus(), public.modulus());
    assert_ne!(fixture_key(0).public.modulus(), public.modulus());
    let request = mrml_acme::ChallengeLifecycle::new(
        9,
        &AcmeUrl::parse("https://local-ca.invalid/order/1", false).unwrap(),
        &AcmeUrl::parse("https://local-ca.invalid/authz/1", false).unwrap(),
        mrml_acme::AcmeIdentifier::Dns(name),
        mrml_acme::ChallengeKind::TlsAlpn01,
        mrml_acme::ChallengeToken::parse("local-token").unwrap(),
        fixture_key(0).public.thumbprint().unwrap(),
        10,
        20,
        1,
    )
    .unwrap()
    .request;
    let authorization = request.key_authorization_digest;
    let mut challenge =
        RsaTlsAlpnSigningKey::new(challenge_public, challenge, 9, 10, authorization).unwrap();
    let mut challenge_der = [0; mrml_acme::MAX_TLS_ALPN_CERTIFICATE];
    assert_eq!(
        write_rsa_tls_alpn01_certificate(
            &challenge_public,
            &name,
            [7; 32],
            &[1],
            b"20260101000000Z",
            b"20300101000000Z",
            9,
            10,
            &mut challenge,
            &mut challenge_der,
        ),
        Err(TlsAlpnError::SigningUnavailable),
    );
    let challenge_der = write_rsa_tls_alpn01_certificate(
        &challenge_public,
        &name,
        authorization,
        &[1],
        b"20260101000000Z",
        b"20300101000000Z",
        9,
        10,
        &mut challenge,
        &mut challenge_der,
    )
    .unwrap();
    let hosted =
        crate::HostedTlsAlpn01Challenge::new_rsa(request, challenge_der, challenge).unwrap();
    let listener = mrml_runtime::TcpListener::bind([127, 0, 0, 1], 0).unwrap();
    let port = listener.local_port().unwrap();
    let server = std::thread::spawn(move || hosted.serve_one(&listener, 11));
    let client = mrml_tls::TlsClientStream::connect_resolved_for_acme_tls_alpn01(
        name.as_str(),
        [127, 0, 0, 1],
        port,
        authorization,
    )
    .unwrap();
    assert_eq!(client.negotiated_protocol(), Some("acme-tls/1"));
    server.join().unwrap().unwrap();

    let mut pss = [0; RSA3072_SIGNATURE_BYTES];
    let wrong = ApprovedTls13CertificateVerify::new([6; 32], route);
    assert_eq!(
        key.sign_tls13_certificate_verify(&wrong, &mut pss),
        Err(IdentityError::ReceiptMismatch)
    );
    let approved = ApprovedTls13CertificateVerify::new([6; 32], key.route());
    key.sign_tls13_certificate_verify(&approved, &mut pss)
        .unwrap();
    assert!(
        rsa_pkcs1_sha256_verify_digest(public.modulus(), PUBLIC_EXPONENT, approved.digest(), &pss)
            .is_err()
    );

    if let Some(directory) = std::env::var_os("MRML_LOCAL_RSA_MIGRATION_ARTIFACTS") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::write(directory.join("git.csr.der"), csr).unwrap();
        std::fs::write(directory.join("challenge.der"), challenge_der).unwrap();
        std::fs::write(directory.join("tls-pss.sig"), pss).unwrap();
        std::fs::write(directory.join("tls-pss.digest"), approved.digest()).unwrap();
    }
}

#[test]
#[ignore = "requires the independently CSR-issued local RSA fixture"]
fn recovered_rsa_account_renews_and_verifies_the_independently_issued_chain() {
    use crate::{
        CertificateChainVerifier, CertificateValidationError, CertificateValidationPolicy,
        ExpectedCertificateKey, HostedCertificateChainVerifier, MAX_IDENTITY_NAMES,
        PemCertificateChain, retrieve_and_verify_certificate,
    };
    use mrml_acme::{
        AcmeIdentifier, LOCAL_AUTHORIZATION_URL, LOCAL_CERTIFICATE_URL, LOCAL_CHALLENGE_URL,
        LOCAL_FINALIZE_URL, LOCAL_ORDER_URL, OrderLifecycle, OrderState, write_finalize_payload,
        write_new_order_payload,
    };

    let fixture_directory = std::path::PathBuf::from(
        std::env::var_os("MRML_LOCAL_RSA_MIGRATION_ARTIFACTS")
            .expect("explicit local fixture directory"),
    );
    let leaf_pem = std::boxed::Box::leak(
        std::fs::read_to_string(fixture_directory.join("git-renewed.pem"))
            .unwrap()
            .into_boxed_str(),
    );
    let leaf_chain = PemCertificateChain::parse(leaf_pem.as_bytes()).unwrap();
    let leaf = mrml_tls::Certificate::parse(leaf_chain.certificate(0).unwrap()).unwrap();
    let csr = std::fs::read(fixture_directory.join("git.csr.der")).unwrap();
    let root_chain =
        PemCertificateChain::parse(&std::fs::read(fixture_directory.join("git-root.pem")).unwrap())
            .unwrap();
    let roots = [root_chain.certificate(0).unwrap()];
    let name = DnsIdentifier::parse("git.example", false).unwrap();
    let RecoveredRsaFixture {
        account,
        directory,
        mut exchange,
        mut authority,
        mut signer,
    } = recover_rollover_fixture(
        LocalAuthorityFault::DropKeyChangeAfterCommitOnce,
        false,
        Some(leaf_pem),
    )
    .unwrap();
    let account_url = account.account_url.unwrap();
    let mut response = std::vec![0; 65_536];
    let mut jws = std::vec![0; 49_152];
    let mut payload = [0; 8192];
    let profile = directory.profiles().next().unwrap().profile;
    let mut order_payload = [0; 2048];
    let new_order =
        write_new_order_payload(&[name], &profile, Some("AQID.AQ"), &mut order_payload).unwrap();
    let finalize = write_finalize_payload(&csr, &mut payload).unwrap();
    for (endpoint, input, status) in [
        (directory.new_order, new_order.as_bytes(), 201),
        (
            AcmeUrl::parse(LOCAL_AUTHORIZATION_URL, false).unwrap(),
            &b""[..],
            200,
        ),
        (
            AcmeUrl::parse(LOCAL_CHALLENGE_URL, false).unwrap(),
            &b"{}"[..],
            200,
        ),
        (
            AcmeUrl::parse(LOCAL_ORDER_URL, false).unwrap(),
            &b""[..],
            200,
        ),
        (
            AcmeUrl::parse(LOCAL_FINALIZE_URL, false).unwrap(),
            finalize.as_bytes(),
            200,
        ),
    ] {
        let result = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &endpoint,
            ProtectedKey::Kid(&account_url),
            input,
            account.generation,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(result.metadata.status, status);
    }
    let now = leaf.not_before() + 60;
    let mut order = OrderLifecycle::create(
        &directory,
        account.generation,
        account.key,
        AcmeUrl::parse(LOCAL_ORDER_URL, false).unwrap(),
        AcmeUrl::parse(LOCAL_FINALIZE_URL, false).unwrap(),
        profile,
        &[AcmeIdentifier::Dns(name)],
        false,
        now + 300,
        4,
    )
    .unwrap();
    order
        .apply_order_response(1, OrderState::Ready, None, now)
        .unwrap();
    order
        .apply_order_response(2, OrderState::Processing, None, now)
        .unwrap();
    order
        .apply_order_response(
            3,
            OrderState::Valid,
            Some(AcmeUrl::parse(LOCAL_CERTIFICATE_URL, false).unwrap()),
            now,
        )
        .unwrap();
    let mut identifiers = [None; MAX_IDENTITY_NAMES];
    identifiers[0] = Some(AcmeIdentifier::Dns(name));
    let policy = CertificateValidationPolicy {
        policy_generation: account.policy_generation,
        ca_class: CaClass::Staging,
        profile,
        order_url_digest: Sha256::digest(order.order_url.as_str().as_bytes()),
        expected_key: ExpectedCertificateKey::Rsa3072(fixture_key(1).public),
        identifiers,
        identifier_count: 1,
        allow_ip_identifiers: false,
        now_unix: now,
        maximum_validity_seconds: 7 * 86_400,
        minimum_remaining_lifetime_seconds: 3_600,
        maximum_chain_length: 3,
        trust_store_digest: root_chain.chain_digest(),
    };
    let mut verifier = HostedCertificateChainVerifier {
        ca_class: policy.ca_class,
        trust_store_digest: policy.trust_store_digest,
        approved_roots: &roots,
    };
    let retrieved = retrieve_and_verify_certificate(
        &directory,
        &account,
        &order,
        &policy,
        &mut exchange,
        &mut authority,
        &mut signer,
        &mut verifier,
        &mut response,
        &mut jws,
    )
    .unwrap_or_else(|_| panic!("fixture RSA certificate retrieval or verification failed"));
    assert_eq!(retrieved.receipt.leaf_spki_digest, leaf.spki_sha256());
    let mut wrong_key = policy;
    wrong_key.expected_key = ExpectedCertificateKey::Rsa3072(fixture_key(0).public);
    assert!(matches!(
        verifier.verify(&retrieved.chain, &wrong_key),
        Err(CertificateValidationError::PublicKeyMismatch)
    ));
    let mut expired = policy;
    expired.now_unix = leaf.not_after() + 1;
    assert!(matches!(
        verifier.verify(&retrieved.chain, &expired),
        Err(CertificateValidationError::InvalidValidity)
    ));
}
