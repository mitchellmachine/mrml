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
use mrml_crypto::{rsa_pkcs1_sha256_sign_digest, rsa_pss_sha256_sign_digest};

pub(crate) struct FixtureKey {
    pub(crate) public: RsaJwk,
    private: [u8; RSA3072_SIGNATURE_BYTES],
}

impl Rsa3072SigningProvider for FixtureKey {
    fn sign_pkcs1_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        rsa_pkcs1_sha256_sign_digest(self.public.modulus(), &self.private, digest, signature)
            .map_err(|_| Rsa3072ProviderError::Unavailable)
    }

    fn sign_pss_sha256(
        &mut self,
        digest: &[u8; 32],
        signature: &mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<(), Rsa3072ProviderError> {
        // Fixed test salt makes independent verification reproducible.
        rsa_pss_sha256_sign_digest(
            self.public.modulus(),
            &self.private,
            digest,
            &[9; 32],
            signature,
        )
        .map_err(|_| Rsa3072ProviderError::Unavailable)
    }
}

impl TemporaryRsa3072SigningProvider for FixtureKey {
    fn retire(&mut self) {
        mrml_crypto::erase_secret_bytes(&mut self.private);
    }
}

pub(crate) fn fixture_key(index: usize) -> FixtureKey {
    // Public synthetic test keys. Never import these values into a service.
    // Independently generated with OpenSSL genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072.
    let (modulus, private) = match index {
        0 => (
            concat!(
                "96125228d032aad01f7f0907da39371586bb9a3622112a88d7db70f6acb24b98c2e23c139d5df029820124afe4340804",
                "c4f53389976bfc18aa73dae89bb0ee30f95170631dfed48213716ecbbb8d025b350cd10fc1461065a6a8acfa76ea3f40",
                "1a24e0d896189ddc95531c0030e09911c4b8dc748eca56851992b76892965a85df575b25415686906862cf6978fe88fd",
                "7019d4437db3bbcb4f88e0e79d2f3b8204c23893aa7060a91be7ecf35ac98290aa8dd1817cac4f30cbf16b2956a6c338",
                "5d3c66fbf4d527f44e7054db792b1b35499fba33c6866e044d93b1a4ea0535928f11626109962d17ef51b71bab0de10e",
                "3d2fae7e44c819716b2bde08a1001b1e8d2f0dc3a2c479e71a632b5470c76ca61b4b5a41461d09d5b2c708fbb7364d3b",
                "d0ac1c5399479f9e10ef98cb4ec7d7c21598b60add681de68eec45f43cc59d54072b84beb63201edf033d226f169c4ec",
                "db84ffb929b88e4056c6160d1beabb8412626a3ac9716405349a254e93d37523d5a9c1f62c9150848c8c88bd6bfe7c8b",
            ),
            concat!(
                "25537c3ceb7fd6ad7a500202827c1d9fcc89a7d3140919ffbc54b7d59ae1a3dce48819b2353f72a7184f497d3830dad7",
                "b8d75610c0695ae415ad4842f7ca7b8c11cef839a6f1c5906ede9554b61addfdaa85bc10039df6211a6134d8fd2fc938",
                "9be81546b99a78d52f0ce35786d0ae31d5b0b720848d7e148fe646990b70bb26360547c5cde9040231fc75a341b56984",
                "43d820cc029d6c35a6dc20386b879e70f9d706f46f7d91052ecc324adb0768e2ab91278d61e187b6d6dafeb0e2fd0a6b",
                "fe67e14c7847fb2d9858364337e4134cb0ef347846da37e91d009222f327cb4db19fe24fb72d2d823a94cdcd0638bfcc",
                "3f89aa7f5766fdbe8c4d66a427b7d912db27c9902994b1ce70f8f3846261d0485405d07f2496dd67a99bea5c6e60fa72",
                "63abb66c6e0850f016da2fcc378511ca473c75f5cb4af8f63fb85de1bc53ca0ba05ce39f6da8d236bf4127b131207074",
                "d47d66105f76c511b54bad323af1876b4f3c57bf2327653d4ff2d7407772a71142fbc3c55237c7db684b0efb1c9f719d",
            ),
        ),
        1 => (
            concat!(
                "d2775fb5f631a06fc883d732e68a29eb5e35d35cee80e5c27d1c8ec015b5fd12da99ca98257bd528fc3091b65462ee73",
                "535da83f0dff89ac8f9d13101602d958fb0a906c930d53aa5ddb67edf154698f0ceb458a067bef730c566d7e94d9b3e6",
                "815789067a9df05870c57a23c8352759823f64d9ac10e853825aeec5a8a83a1ff6908de488fe566d95b1e99b4eef0e38",
                "05b87386a421c3155d274ac6e3a16c2adabd2887aee89c6721463a16132b8798027c8749d2de683907287eeec4afce3d",
                "85cfed0939675a7cd8b9d8d376033c6544d378d8480493a216f0f01fe4e0fc573463f78f08835205cccf13360110df72",
                "be0aa001dc9c0235f4d4533d5f9ee9df02549d9f514be16bcfe65055f04f83f103b6a1463b1c30af704700cd9f9a901d",
                "333b7f4ea7854b81051de6d33a6e0fce3d76ccd1de4e76492dc8333283d793ddf058c78f09e9f2c85f723618088ad7d7",
                "9ef8b7ebe2152fdd2ae6639b8c7cbe5d4185ad5cbeee401d6b9e490b0390745f9a4d0d403b5310cf9d8aaef8a7b7ad05",
            ),
            concat!(
                "04b5a42023beaf8ae0cf4670fea4a7d47afab45c977fade480bd335a8c01d304697cd882381081d0157896c220384882",
                "af2260e1ec53c40666fe4a4f6956adfb663eb1c5a432bfa507cda1913afdbb10f6e68adb5052d4a45be9d1306c6f44ad",
                "cb4624ac4ef11ad037d1cb6e628c01f1e84eb7d88117adc3349f0949c600e1b01669dcaaf8ffcbfa4ec7b8e4ff4aad24",
                "46c87e594c71eef61aec06a9d5ad2688fcf50fa39d9fd9e41ae401e7bd8d134f2cfb1161ef04880b82a3fed723f29528",
                "53e2db245eafae82dca0a5d8defa9eb2c0f2900252b9ee8ac37a81896182552c9c46ff2622478d2d024d36d9607b6607",
                "45ba3327c5181f9fb730744e93bfdb5fbe72eee9c55c3af1b662424f8d47f099cdc5121ff0eb9b385a94a7d6cf8ad599",
                "2c50a99d12f91828c8c579044352de28ed9f35e20df28bfbf4e1fd8d422d2b550c5a69ac06484368b8437015dcb8995f",
                "67995ea648b5b4fbf2fd96c5ffcb1b13b1d6014236603cc2d601d2abba501f7a726453f957a669f5f36303256b56c531",
            ),
        ),
        2 => (
            concat!(
                "abd36be93650832fdadf589832c31d0447e9ba7d278d4d2fbd373baf081e33e274ae3cb1fca115b8de43f0fa9a9b0548",
                "01f91b712267e2c5077fcb904a8261b232eca8e23b23ae65c4a69c4b22ac673c983785db6ad55c1e7b026575c8760655",
                "b79c22ddc174426162083859eea523f5906aaee2f4c5d475636190990e120ae1fd96688222954ac2fae25fce450158a3",
                "a64dc77f576fb760629d563c0040cb8f663307aac9b2a7cdc7be8a6a76702decba66a7b3976581fcf4d631ac6b36d2bc",
                "17fffe7cc1c5e9b5c4958412bd08a89ddcff2bd88a047bc7a050c032620392e28097e29ec3c2056381aeb24546ad8eb6",
                "9c29b3b42d0ce926799e295317808be60be27b530cb2fd4f9af656c285966826819a80c25fcbf728cf9c92c702f638d9",
                "d1d54481acd5b310980a147b54b29a528fa57117f754871fa2da29290bfa66a6753210ae1f85fee8c9a529a7f127d1eb",
                "d2acf19fa0c05eb340575721fa1c6190bbe92d30f5a2ce9a546560507f958de2fef70a3931c7e20ea3dba2e4473306d5",
            ),
            concat!(
                "24ad335a8b6a722633dcfac73a06a5d9f513b1e7e71a65406c6e2ec234c465a4cfed252d84d44993b575e1294cf90c0e",
                "8bc545934799cf30e961e0ecc2cac3d9cabef3699ee005e8d92a0b308a8d2c5825d1ac33e2c0fa31d365f68c46a6d2c1",
                "5738efc44ff7e5f76d7a7db4cc98d96d204f755722925bc056df4b83301aafd1ff542ca8a283257b2b1c4900f97fc910",
                "dd7dbab8b6cc34e351096e8fce2a06896c72360fc18fedfba1c84d395e60a19ce748e441146ee9693a45c242a07c0a4d",
                "1c02d01243fbcef194f97954892b47887bc3f4cb9f13a57f80b51df03f745ef2bb93adc8634c2eb4f440109cbcd4f0cd",
                "01a56369276ceb2cd88aa6de09c39928315570337f797164bcf958b49d2f11614e72bcdd9a57f6223c641d4146b5597e",
                "df1186983765f898d8390bdde31e940803a9bce00528cdf256d2ceea40ab202b37ab9cdd4ff3af7e004598620bdf6c3d",
                "fe6fc789c5151210430ad96f0e5389bbd7738c3f0c0f2e53d0589921f8b73f481b3be9aa188b03b8869e92ebc1de1841",
            ),
        ),
        _ => panic!("unknown test key"),
    };
    fn decode(value: &str) -> [u8; RSA3072_SIGNATURE_BYTES] {
        core::array::from_fn(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap()
        })
    }
    FixtureKey {
        public: RsaJwk::from_components(&decode(modulus), PUBLIC_EXPONENT).unwrap(),
        private: decode(private),
    }
}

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
