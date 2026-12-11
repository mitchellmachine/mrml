#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(test)]
fn test_rsa_jwk(discriminator: u8) -> RsaJwk {
    let mut modulus = [0xa5; 384];
    modulus[1] = discriminator;
    RsaJwk::from_components(&modulus, &[1, 0, 1]).unwrap()
}

mod account;
mod ari;
mod base64url;
mod challenge;
mod challenge_http;
mod challenge_tls_alpn;
mod csr;
mod directory;
mod identifier;
mod ip_identifier;
mod jose;
mod local_authority;
mod nonce;
mod operation;
mod order;
mod payload;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod platform;
mod problem;
mod profile;
mod response;
mod state;
mod transaction;
mod transport;
mod transport_capability;
mod url;

pub use account::{
    AccountError, AccountLifecycle, AccountOperation, AccountPolicy, CaClass, OwnerTermsApproval,
    PreparedAccountAction, PreparedTermsTransition,
};
pub use ari::{
    AriCertificateId, AriError, AriFetchError, MAX_ARI_CERTIFICATE_ID, MAX_ARI_RESPONSE_BYTES,
    RenewalInfo, RenewalWindow, fetch_renewal_info,
};
pub use base64url::{Base64UrlError, decode_base64url, encode_base64url};
pub use challenge::{
    ChallengeError, ChallengeLifecycle, ChallengePublicationRequest, ChallengePublisher,
    ChallengeToken, MAX_CHALLENGE_TOKEN, MAX_KEY_AUTHORIZATION, PublicationReceipt,
    PublicationState, dns01_txt_digest, publication_binding_digest, write_key_authorization,
};
pub use challenge_http::{
    Http01Error, MAX_HTTP01_HEADERS, MAX_HTTP01_REQUEST, validate_http01_identifier_request,
    validate_http01_request,
};
pub use challenge_tls_alpn::{
    ACME_TLS_ALPN_PROTOCOL, ApprovedTlsAlpnCertificateDigest, MAX_TLS_ALPN_CERTIFICATE,
    RsaTlsAlpnCertificateSigner, TlsAlpnError, TlsAlpnSelection,
    select_tls_alpn01, write_rsa_tls_alpn01_certificate,
};
pub use csr::{
    ApprovedCsrDigest, CsrError, MAX_CSR_BYTES, MAX_CSR_IDENTIFIERS, RsaPkcs10Signer,
    write_rsa_pkcs10_csr,
    write_rsa_pkcs10_csr_identifiers,
};
pub use directory::{
    AcmeDirectory, DirectoryError, MAX_CAA_IDENTITIES, MAX_DIRECTORY_BYTES, MAX_DIRECTORY_PROFILES,
    ProfileAdvertisement,
};
pub use identifier::{
    AcmeIdentifier, AcmeIdentifierError, DnsIdentifier, IdentifierError, MAX_DNS_NAME,
};
pub use ip_identifier::{IpIdentifier, IpIdentifierError, MAX_IP_IDENTIFIER_TEXT};
pub use jose::{
    AccountJwk, AcmeJwsAlgorithm, AcmeJwsEnvelopeWriter, AcmeJwsSignature, AcmeJwsSigner,
    ApprovedAcmeJwsDigest, ApprovedEabMac, ExternalAccountMac, JoseError,
    JwkThumbprint, MAX_JWS_PAYLOAD, MAX_RSA_SIGNATURE_BYTES, ProtectedKey, RsaJwk,
    write_external_account_binding, write_flattened_jws, write_key_change_inner_jws,
};
pub use local_authority::{
    DeterministicAcmeAuthority, FirstPartyRsaJwsVerifier, LOCAL_ACCOUNT_URL,
    LOCAL_AUTHORIZATION_URL, LOCAL_CERTIFICATE_URL, LOCAL_CHALLENGE_URL, LOCAL_DIRECTORY_URL,
    LOCAL_FINALIZE_URL, LOCAL_KEY_CHANGE_URL, LOCAL_NEW_ACCOUNT_URL, LOCAL_NEW_NONCE_URL,
    LOCAL_NEW_ORDER_URL, LOCAL_ORDER_URL, LOCAL_RENEWAL_INFO_CERTIFICATE_URL,
    LOCAL_RENEWAL_INFO_URL, LOCAL_REVOKE_URL, LocalAccountKey, LocalAuthorityChallenge,
    LocalAuthorityError, LocalAuthorityFault, LocalAuthorityIdentifier, LocalAuthorityState,
    LocalJwsVerifier,
};
pub use nonce::{MAX_NONCE_BYTES, MAX_NONCES, MAX_SEEN_NONCES, NonceError, NoncePool, ReplayNonce};
pub use operation::{
    AccountActionResolutionError, AccountCreateBuffers, AccountRecoveryError, AccountRolloverError,
    AccountRolloverFailure, AccountUpdateError, AccountUpdateFailure, AuthorizationFetchError,
    AuthorizationResource, ChallengeSubmission, ChallengeSubmitError, CreateAccountError,
    DirectoryFetchError, Dns01ActivationEvidence, Dns01ChallengeSubmission,
    EXISTING_ACCOUNT_LOOKUP_PAYLOAD, FinalizeError, FinalizeFailure, OrderCreateBuffers,
    OrderCreateError, OrderCreateFailure, OrderPollError, OrderPollReceipt, PreauthorizationError,
    PreauthorizationResource, PrepareOrderError, PreparedOrderCreation, PreparedPreauthorization,
    RevocationOutcome, RevokeCertificateError, TermsTransitionError, TermsTransitionFailure,
    confirm_account_rollover, execute_prepared_account_create, execute_prepared_account_rollover,
    execute_prepared_account_update, execute_prepared_finalize, execute_prepared_order_create,
    execute_prepared_preauthorization, execute_prepared_terms_transition, fetch_authorization,
    fetch_directory, poll_order, prepare_order_creation, prepare_preauthorization,
    recover_uncertain_account_creation, resolve_uncertain_account_action, revoke_certificate,
    trigger_propagated_dns01_challenge, trigger_published_challenge,
};
pub use order::{
    AuthorizationBinding, AuthorizationState, ChallengeKind, ChallengeState, MAX_AUTHORIZATIONS,
    MAX_CHALLENGES_PER_AUTHORIZATION, MAX_ORDER_IDENTIFIERS, OrderError, OrderLifecycle,
    PreparedFinalization,
};
pub use payload::{
    MAX_ACCOUNT_CONTACT_BYTES, MAX_ACCOUNT_CONTACTS, MAX_ACME_PAYLOAD_BYTES, PayloadError,
    account_contacts_digest, write_account_contacts_payload, write_account_status_payload,
    write_finalize_payload, write_new_account_payload, write_new_order_identifiers_payload,
    write_new_order_payload, write_preauthorization_identifier_payload,
    write_preauthorization_payload, write_revocation_payload, write_terms_agreement_payload,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use platform::{HostedAcmeTransport, HostedTransportError};
pub use problem::{
    AcmeProblem, AcmeSubproblem, MAX_PROBLEM_BYTES, MAX_PROBLEM_DETAIL, MAX_PROBLEM_TYPE,
    MAX_SUBPROBLEMS, ProblemError, ProblemText,
};
pub use profile::{CertificateProfile, MAX_PROFILE_NAME, ProfileError};
pub use response::{
    AccountContact, ParsedAccountResponse, ParsedAccountStatus, ParsedAuthorizationResponse,
    ParsedChallenge, ParsedOrderResponse, ResponseError, parse_account_response,
    parse_authorization_response, parse_order_response,
};
pub use state::{AccountState, OrderState, StateError};
pub use transaction::{AcmePostError, AcmePostResponse, MAX_JWS_REQUEST_BYTES, post_jws};
pub use transport::{
    AcmeContentType, AcmeExchange, AcmeHttpMethod, AcmeResponseMetadata, AcmeResponseType,
    AcmeTransport, AcmeTransportRequest, AcmeTransportResponse, BadNonceRetry,
    MAX_ACME_RESPONSE_BODY, MAX_ALTERNATE_LINK_BYTES, MAX_ALTERNATE_LINKS, MAX_BAD_NONCE_RETRIES,
    MAX_CONTENT_TYPE_BYTES, MAX_RETRY_AFTER_BYTES, TransportError,
};
pub use transport_capability::{
    AcmeHttpsCapability, AcmeHttpsRoute, CapabilityAcmeTransport, CapabilityHttpsRequest,
    CapabilityHttpsResponse, CapabilityTransportError,
};
pub use url::{AcmeOrigin, AcmeScheme, AcmeUrl, MAX_URL_BYTES, UrlError};
