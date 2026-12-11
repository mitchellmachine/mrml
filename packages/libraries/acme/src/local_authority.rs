use crate::jose::MAX_JWK_JSON;
use crate::{
    AccountJwk, AcmeContentType, AcmeHttpMethod, AcmeTransport, AcmeTransportRequest,
    AcmeTransportResponse, MAX_RSA_SIGNATURE_BYTES, RsaJwk, decode_base64url,
};
use mrml_crypto::{Sha256, rsa_pkcs1_sha256_verify_digest};
pub const LOCAL_DIRECTORY_URL: &str = "https://local-ca.invalid/acme/directory";
pub const LOCAL_NEW_NONCE_URL: &str = "https://local-ca.invalid/acme/new-nonce";
pub const LOCAL_NEW_ACCOUNT_URL: &str = "https://local-ca.invalid/acme/new-account";
pub const LOCAL_ACCOUNT_URL: &str = "https://local-ca.invalid/acme/account/1";
pub const LOCAL_NEW_ORDER_URL: &str = "https://local-ca.invalid/acme/new-order";
pub const LOCAL_ORDER_URL: &str = "https://local-ca.invalid/acme/order/1";
pub const LOCAL_AUTHORIZATION_URL: &str = "https://local-ca.invalid/acme/authz/1";
pub const LOCAL_CHALLENGE_URL: &str = "https://local-ca.invalid/acme/challenge/1";
pub const LOCAL_FINALIZE_URL: &str = "https://local-ca.invalid/acme/order/1/finalize";
pub const LOCAL_CERTIFICATE_URL: &str = "https://local-ca.invalid/acme/certificate/1";
pub const LOCAL_ALTERNATE_CERTIFICATE_URL: &str =
    "https://local-ca.invalid/acme/certificate/1/alternate";
pub const LOCAL_REVOKE_URL: &str = "https://local-ca.invalid/acme/revoke-cert";
pub const LOCAL_RENEWAL_INFO_URL: &str = "https://local-ca.invalid/acme/renewal-info";
// The authority key identifier and DER serial of the local Certd RSA fixture.
pub const LOCAL_RENEWAL_INFO_CERTIFICATE_URL: &str =
    "https://local-ca.invalid/acme/renewal-info/yVXQIsBIBu4NWgOI0_PlFplgPLQ.ANU";
pub const LOCAL_KEY_CHANGE_URL: &str = "https://local-ca.invalid/acme/key-change";
const DIRECTORY: &str = r#"{"newNonce":"https://local-ca.invalid/acme/new-nonce","newAccount":"https://local-ca.invalid/acme/new-account","newOrder":"https://local-ca.invalid/acme/new-order","revokeCert":"https://local-ca.invalid/acme/revoke-cert","keyChange":"https://local-ca.invalid/acme/key-change","renewalInfo":"https://local-ca.invalid/acme/renewal-info","meta":{"termsOfService":"https://local-ca.invalid/terms/v1","website":"https://local-ca.invalid/","caaIdentities":["local-ca.invalid"],"profiles":{"classic":"https://local-ca.invalid/profiles/classic"}}}"#;
const DIRECTORY_EAB: &str = r#"{"newNonce":"https://local-ca.invalid/acme/new-nonce","newAccount":"https://local-ca.invalid/acme/new-account","newOrder":"https://local-ca.invalid/acme/new-order","revokeCert":"https://local-ca.invalid/acme/revoke-cert","keyChange":"https://local-ca.invalid/acme/key-change","renewalInfo":"https://local-ca.invalid/acme/renewal-info","meta":{"termsOfService":"https://local-ca.invalid/terms/v1","externalAccountRequired":true,"website":"https://local-ca.invalid/","caaIdentities":["local-ca.invalid"],"profiles":{"classic":"https://local-ca.invalid/profiles/classic"}}}"#;
const DIRECTORY_PROFILE_CHANGED: &str = r#"{"newNonce":"https://local-ca.invalid/acme/new-nonce","newAccount":"https://local-ca.invalid/acme/new-account","newOrder":"https://local-ca.invalid/acme/new-order","revokeCert":"https://local-ca.invalid/acme/revoke-cert","keyChange":"https://local-ca.invalid/acme/key-change","renewalInfo":"https://local-ca.invalid/acme/renewal-info","meta":{"termsOfService":"https://local-ca.invalid/terms/v1","website":"https://local-ca.invalid/","caaIdentities":["local-ca.invalid"],"profiles":{"shortlived":"https://local-ca.invalid/profiles/shortlived"}}}"#;
const LOCAL_EAB_KEY_IDENTIFIER: &str = "local-eab-key";
const ACCOUNT: &str =
    r#"{"status":"valid","contact":[],"orders":"https://local-ca.invalid/acme/orders/1"}"#;
const ACCOUNT_DEACTIVATED: &str =
    r#"{"status":"deactivated","contact":[],"orders":"https://local-ca.invalid/acme/orders/1"}"#;
const RENEWAL_INFO: &str = r#"{"suggestedWindow":{"start":"2027-10-01T00:00:00Z","end":"2027-10-15T00:00:00Z"},"explanationURL":"https://local-ca.invalid/renewal-policy"}"#;
const ORDER_PENDING: &str = r#"{"status":"pending","identifiers":[{"type":"dns","value":"git.example"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","profile":"classic"}"#;
const ORDER_READY: &str = r#"{"status":"ready","identifiers":[{"type":"dns","value":"git.example"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","profile":"classic"}"#;
const ORDER_VALID: &str = r#"{"status":"valid","identifiers":[{"type":"dns","value":"git.example"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","certificate":"https://local-ca.invalid/acme/certificate/1","profile":"classic"}"#;
const ORDER_IP_PENDING: &str = r#"{"status":"pending","identifiers":[{"type":"ip","value":"192.0.2.1"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","profile":"classic"}"#;
const ORDER_IP_READY: &str = r#"{"status":"ready","identifiers":[{"type":"ip","value":"192.0.2.1"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","profile":"classic"}"#;
const ORDER_IP_VALID: &str = r#"{"status":"valid","identifiers":[{"type":"ip","value":"192.0.2.1"}],"authorizations":["https://local-ca.invalid/acme/authz/1"],"finalize":"https://local-ca.invalid/acme/order/1/finalize","certificate":"https://local-ca.invalid/acme/certificate/1","profile":"classic"}"#;
const AUTH_PENDING: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"pending","wildcard":false,"challenges":[{"type":"http-01","url":"https://local-ca.invalid/acme/challenge/1","status":"pending","token":"local-token"}]}"#;
const AUTH_VALID: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"valid","wildcard":false,"challenges":[{"type":"http-01","url":"https://local-ca.invalid/acme/challenge/1","status":"valid","token":"local-token"}]}"#;
const AUTH_IP_PENDING: &str = r#"{"identifier":{"type":"ip","value":"192.0.2.1"},"status":"pending","wildcard":false,"challenges":[{"type":"http-01","url":"https://local-ca.invalid/acme/challenge/1","status":"pending","token":"local-token"}]}"#;
const AUTH_IP_VALID: &str = r#"{"identifier":{"type":"ip","value":"192.0.2.1"},"status":"valid","wildcard":false,"challenges":[{"type":"http-01","url":"https://local-ca.invalid/acme/challenge/1","status":"valid","token":"local-token"}]}"#;
const AUTH_TLS_ALPN_PENDING: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"pending","wildcard":false,"challenges":[{"type":"tls-alpn-01","url":"https://local-ca.invalid/acme/challenge/1","status":"pending","token":"local-token"}]}"#;
const AUTH_TLS_ALPN_VALID: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"valid","wildcard":false,"challenges":[{"type":"tls-alpn-01","url":"https://local-ca.invalid/acme/challenge/1","status":"valid","token":"local-token"}]}"#;
const AUTH_DNS_PENDING: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"pending","wildcard":false,"challenges":[{"type":"dns-01","url":"https://local-ca.invalid/acme/challenge/1","status":"pending","token":"local-token"}]}"#;
const AUTH_DNS_VALID: &str = r#"{"identifier":{"type":"dns","value":"git.example"},"status":"valid","wildcard":false,"challenges":[{"type":"dns-01","url":"https://local-ca.invalid/acme/challenge/1","status":"valid","token":"local-token"}]}"#;
const SYNTHETIC_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nTUlNRS1CT1VOREVELUxPQ0FMLUNBLUZJWFRVUkU=\n-----END CERTIFICATE-----\n";
const MALFORMED_CERTIFICATE: &str =
    "-----BEGIN CERTIFICATE-----\nA===\n-----END CERTIFICATE-----\n";
const NONCES: [&str; 16] = [
    "local-nonce-01",
    "local-nonce-02",
    "local-nonce-03",
    "local-nonce-04",
    "local-nonce-05",
    "local-nonce-06",
    "local-nonce-07",
    "local-nonce-08",
    "local-nonce-09",
    "local-nonce-10",
    "local-nonce-11",
    "local-nonce-12",
    "local-nonce-13",
    "local-nonce-14",
    "local-nonce-15",
    "local-nonce-16",
];
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAuthorityState {
    Empty,
    AccountValid,
    OrderPending,
    AuthorizationValid,
    OrderValid,
    Revoked,
    AccountDeactivated,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAuthorityChallenge {
    Http01,
    TlsAlpn01,
    Dns01,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAuthorityIdentifier {
    Dns,
    Ip,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAuthorityFault {
    None,
    BadNonceOnce,
    DropResponseOnce,
    DropKeyChangeBeforeCommitOnce,
    DropKeyChangeAfterCommitOnce,
    DifferentExistingAccountLocationOnce,
    DelayOrderOnce,
    RateLimitAriOnce,
    RateLimitOrderOnce,
    StaleAuthorizationOnce,
    ContradictoryOrderOnce,
    MalformedCertificateOnce,
    ProfileAdvertisementChanges,
    ReplayNonceOnce,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAuthorityError {
    WrongMethod,
    WrongEndpoint,
    WrongContentType,
    OutputTooSmall,
    MalformedJws,
    InvalidNonce,
    InvalidProtectedHeader,
    InvalidSignature,
    InvalidState,
    InjectedDrop,
}
pub trait LocalJwsVerifier {
    fn verify(&mut self, key: &RsaJwk, digest: &[u8; 32], signature: &[u8]) -> bool;
    fn verify_eab(&mut self, _: &str, _: &[u8; 32], _: &[u8; 32]) -> bool {
        false
    }
}
pub struct FirstPartyRsaJwsVerifier;
impl LocalJwsVerifier for FirstPartyRsaJwsVerifier {
    fn verify(&mut self, key: &RsaJwk, digest: &[u8; 32], signature: &[u8]) -> bool {
        let (exponent, start) = key.exponent();
        rsa_pkcs1_sha256_verify_digest(key.modulus(), &exponent[start..], digest, signature)
            .is_ok()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LocalAccountKey(RsaJwk);

impl From<RsaJwk> for LocalAccountKey {
    fn from(key: RsaJwk) -> Self {
        Self(key)
    }
}

impl LocalAccountKey {
    fn jwk(&self) -> AccountJwk<'_> {
        (&self.0).into()
    }
}

pub struct DeterministicAcmeAuthority<V> {
    verifier: V,
    key: LocalAccountKey,
    state: LocalAuthorityState,
    nonce: usize,
    nonce_live: bool,
    fault: LocalAuthorityFault,
    fault_used: bool,
    certificate: &'static str,
    alternate_certificate: Option<&'static str>,
    alternate_links_current: bool,
    require_eab: bool,
    challenge: LocalAuthorityChallenge,
    identifier: LocalAuthorityIdentifier,
}
impl<V> DeterministicAcmeAuthority<V> {
    pub fn new(verifier: V, key: impl Into<LocalAccountKey>) -> Self {
        Self {
            verifier,
            key: key.into(),
            state: LocalAuthorityState::Empty,
            nonce: 0,
            nonce_live: false,
            fault: LocalAuthorityFault::None,
            fault_used: false,
            certificate: SYNTHETIC_CERTIFICATE,
            alternate_certificate: None,
            alternate_links_current: false,
            require_eab: false,
            challenge: LocalAuthorityChallenge::Http01,
            identifier: LocalAuthorityIdentifier::Dns,
        }
    }
    pub const fn state(&self) -> LocalAuthorityState {
        self.state
    }
    pub const fn account_key(&self) -> LocalAccountKey {
        self.key
    }
    pub fn inject(&mut self, fault: LocalAuthorityFault) {
        self.fault = fault;
        self.fault_used = false
    }
    pub fn with_certificate(mut self, pem_chain: &'static str) -> Self {
        self.certificate = pem_chain;
        self
    }
    pub fn with_alternate_certificate(mut self, pem_chain: &'static str) -> Self {
        self.alternate_certificate = Some(pem_chain);
        self
    }
    pub fn require_external_account_binding(mut self) -> Self {
        self.require_eab = true;
        self
    }
    pub fn with_challenge(mut self, challenge: LocalAuthorityChallenge) -> Self {
        self.challenge = challenge;
        self
    }
    pub fn with_identifier(mut self, identifier: LocalAuthorityIdentifier) -> Self {
        self.identifier = identifier;
        if identifier == LocalAuthorityIdentifier::Ip {
            self.challenge = LocalAuthorityChallenge::Http01;
        }
        self
    }
    fn issue_nonce(&mut self) -> &'static str {
        self.nonce = (self.nonce + 1) % NONCES.len();
        self.nonce_live = true;
        NONCES[self.nonce]
    }
}
impl<V: LocalJwsVerifier> AcmeTransport for DeterministicAcmeAuthority<V> {
    type Error = LocalAuthorityError;
    fn exchange(
        &mut self,
        r: AcmeTransportRequest<'_>,
        out: &mut [u8],
    ) -> Result<AcmeTransportResponse<'_>, Self::Error> {
        self.alternate_links_current = false;
        let url = r.url.as_str();
        if r.method == AcmeHttpMethod::Get && url == LOCAL_DIRECTORY_URL {
            let directory = if self.fault == LocalAuthorityFault::ProfileAdvertisementChanges {
                if self.fault_used {
                    DIRECTORY_PROFILE_CHANGED
                } else {
                    self.fault_used = true;
                    DIRECTORY
                }
            } else if self.require_eab {
                DIRECTORY_EAB
            } else {
                DIRECTORY
            };
            return reply(
                out,
                200,
                LOCAL_DIRECTORY_URL,
                None,
                None,
                Some("application/json"),
                directory,
            );
        }
        if r.method == AcmeHttpMethod::Get && url == LOCAL_RENEWAL_INFO_CERTIFICATE_URL {
            if self.fault == LocalAuthorityFault::RateLimitAriOnce && !self.fault_used {
                self.fault_used = true;
                return Ok(AcmeTransportResponse {
                    status: 429,
                    effective_url: LOCAL_RENEWAL_INFO_CERTIFICATE_URL,
                    replay_nonce: None,
                    retry_after: Some("3600"),
                    location: None,
                    content_type: Some("application/problem+json"),
                    body_length: 0,
                });
            }
            if out.len() < RENEWAL_INFO.len() {
                return Err(LocalAuthorityError::OutputTooSmall);
            }
            out[..RENEWAL_INFO.len()].copy_from_slice(RENEWAL_INFO.as_bytes());
            return Ok(AcmeTransportResponse {
                status: 200,
                effective_url: LOCAL_RENEWAL_INFO_CERTIFICATE_URL,
                replay_nonce: None,
                retry_after: None,
                location: None,
                content_type: Some("application/json"),
                body_length: RENEWAL_INFO.len(),
            });
        }
        if r.method == AcmeHttpMethod::Head && url == LOCAL_NEW_NONCE_URL {
            return Ok(AcmeTransportResponse {
                status: 200,
                effective_url: LOCAL_NEW_NONCE_URL,
                replay_nonce: Some(self.issue_nonce()),
                retry_after: None,
                location: None,
                content_type: None,
                body_length: 0,
            });
        }
        if r.method != AcmeHttpMethod::Post {
            return Err(LocalAuthorityError::WrongMethod);
        }
        if r.content_type != AcmeContentType::JoseJson {
            return Err(LocalAuthorityError::WrongContentType);
        }
        let effective = canonical_endpoint(url).ok_or(LocalAuthorityError::WrongEndpoint)?;
        if self.fault == LocalAuthorityFault::DropResponseOnce && !self.fault_used {
            self.fault_used = true;
            return Err(LocalAuthorityError::InjectedDrop);
        }
        let mut payload_buffer = [0u8; 8192];
        let (payload_len, signed_by_account_key) = validate_jws(
            &mut self.verifier,
            &self.key,
            url,
            r.body,
            NONCES[self.nonce],
            self.nonce_live,
            &mut payload_buffer,
        )?;
        let payload = &payload_buffer[..payload_len];
        self.nonce_live = false;
        if self.fault == LocalAuthorityFault::BadNonceOnce && !self.fault_used {
            self.fault_used = true;
            return reply(
                out,
                400,
                effective,
                Some(self.issue_nonce()),
                None,
                Some("application/problem+json"),
                r#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#,
            );
        }
        let consumed_nonce = NONCES[self.nonce];
        let issued_nonce = self.issue_nonce();
        let next = if self.fault == LocalAuthorityFault::ReplayNonceOnce && !self.fault_used {
            self.fault_used = true;
            Some(consumed_nonce)
        } else {
            Some(issued_nonce)
        };
        match url {
            LOCAL_NEW_ACCOUNT_URL => {
                if contains(payload, r#""onlyReturnExisting":true"#) {
                    if self.state != LocalAuthorityState::AccountValid || !signed_by_account_key {
                        return reply(
                            out,
                            400,
                            effective,
                            next,
                            None,
                            Some("application/problem+json"),
                            r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","status":400}"#,
                        );
                    }
                    let location = if self.fault
                        == LocalAuthorityFault::DifferentExistingAccountLocationOnce
                        && !self.fault_used
                    {
                        self.fault_used = true;
                        "https://local-ca.invalid/acme/acct/different"
                    } else {
                        LOCAL_ACCOUNT_URL
                    };
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        Some(location),
                        Some("application/json"),
                        ACCOUNT,
                    );
                }
                if self.state != LocalAuthorityState::Empty || !contains(payload, b"{") {
                    return Err(LocalAuthorityError::InvalidState);
                }
                if self.require_eab {
                    validate_external_account_binding(&mut self.verifier, &self.key, payload)?;
                }
                self.state = LocalAuthorityState::AccountValid;
                reply(
                    out,
                    201,
                    effective,
                    next,
                    Some(LOCAL_ACCOUNT_URL),
                    Some("application/json"),
                    ACCOUNT,
                )
            }
            LOCAL_ACCOUNT_URL => {
                if self.state != LocalAuthorityState::AccountValid {
                    return Err(LocalAuthorityError::InvalidState);
                }
                if payload.is_empty() || contains(payload, r#""contact":"#) {
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        None,
                        Some("application/json"),
                        ACCOUNT,
                    );
                }
                if contains(payload, r#""status":"deactivated""#) {
                    self.state = LocalAuthorityState::AccountDeactivated;
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        None,
                        Some("application/json"),
                        ACCOUNT_DEACTIVATED,
                    );
                }
                Err(LocalAuthorityError::InvalidState)
            }
            LOCAL_KEY_CHANGE_URL => {
                if self.state != LocalAuthorityState::AccountValid {
                    return Err(LocalAuthorityError::InvalidState);
                }
                let new_key = validate_key_change(&mut self.verifier, &self.key, payload)?;
                if self.fault == LocalAuthorityFault::DropKeyChangeBeforeCommitOnce
                    && !self.fault_used
                {
                    self.fault_used = true;
                    return Err(LocalAuthorityError::InjectedDrop);
                }
                self.key = new_key;
                if self.fault == LocalAuthorityFault::DropKeyChangeAfterCommitOnce
                    && !self.fault_used
                {
                    self.fault_used = true;
                    return Err(LocalAuthorityError::InjectedDrop);
                }
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/json"),
                    ACCOUNT,
                )
            }
            LOCAL_NEW_ORDER_URL => {
                if self.fault == LocalAuthorityFault::RateLimitOrderOnce && !self.fault_used {
                    self.fault_used = true;
                    return reply_with_retry(
                        out,
                        429,
                        effective,
                        next,
                        "120",
                        Some("application/problem+json"),
                        r#"{"type":"urn:ietf:params:acme:error:rateLimited","status":429}"#,
                    );
                }
                if self.state != LocalAuthorityState::AccountValid
                    || !match self.identifier {
                        LocalAuthorityIdentifier::Dns => {
                            contains(payload, r#""type":"dns""#)
                                && contains(payload, r#""value":"git.example""#)
                        }
                        LocalAuthorityIdentifier::Ip => {
                            contains(payload, r#""type":"ip""#)
                                && contains(payload, r#""value":"192.0.2.1""#)
                        }
                    }
                {
                    return Err(LocalAuthorityError::InvalidState);
                }
                self.state = LocalAuthorityState::OrderPending;
                reply(
                    out,
                    201,
                    effective,
                    next,
                    Some(LOCAL_ORDER_URL),
                    Some("application/json"),
                    order_body(self.identifier, LocalAuthorityState::OrderPending),
                )
            }
            LOCAL_AUTHORIZATION_URL => {
                if self.fault == LocalAuthorityFault::StaleAuthorizationOnce
                    && !self.fault_used
                    && self.state == LocalAuthorityState::AuthorizationValid
                {
                    self.fault_used = true;
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        None,
                        Some("application/json"),
                        authorization_body(self.identifier, self.challenge, false),
                    );
                }
                let body = if self.state == LocalAuthorityState::OrderPending {
                    authorization_body(self.identifier, self.challenge, false)
                } else if matches!(
                    self.state,
                    LocalAuthorityState::AuthorizationValid | LocalAuthorityState::OrderValid
                ) {
                    authorization_body(self.identifier, self.challenge, true)
                } else {
                    return Err(LocalAuthorityError::InvalidState);
                };
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/json"),
                    body,
                )
            }
            LOCAL_CHALLENGE_URL => {
                if self.state != LocalAuthorityState::OrderPending || payload != b"{}" {
                    return Err(LocalAuthorityError::InvalidState);
                }
                self.state = LocalAuthorityState::AuthorizationValid;
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/json"),
                    authorization_body(self.identifier, self.challenge, true),
                )
            }
            LOCAL_ORDER_URL => {
                if self.fault == LocalAuthorityFault::ContradictoryOrderOnce
                    && !self.fault_used
                    && self.state == LocalAuthorityState::OrderValid
                {
                    self.fault_used = true;
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        None,
                        Some("application/json"),
                        order_body(self.identifier, LocalAuthorityState::OrderPending),
                    );
                }
                let body = match self.state {
                    LocalAuthorityState::OrderPending => {
                        order_body(self.identifier, LocalAuthorityState::OrderPending)
                    }
                    LocalAuthorityState::AuthorizationValid => {
                        order_body(self.identifier, LocalAuthorityState::AuthorizationValid)
                    }
                    LocalAuthorityState::OrderValid => {
                        order_body(self.identifier, LocalAuthorityState::OrderValid)
                    }
                    _ => return Err(LocalAuthorityError::InvalidState),
                };
                if self.fault == LocalAuthorityFault::DelayOrderOnce && !self.fault_used {
                    self.fault_used = true;
                    return reply(
                        out,
                        200,
                        effective,
                        next,
                        None,
                        Some("application/json"),
                        order_body(self.identifier, LocalAuthorityState::OrderPending),
                    );
                }
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/json"),
                    body,
                )
            }
            LOCAL_FINALIZE_URL => {
                if self.state != LocalAuthorityState::AuthorizationValid
                    || !contains(payload, "csr")
                {
                    return Err(LocalAuthorityError::InvalidState);
                }
                self.state = LocalAuthorityState::OrderValid;
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/json"),
                    order_body(self.identifier, LocalAuthorityState::OrderValid),
                )
            }
            LOCAL_CERTIFICATE_URL => {
                if self.state != LocalAuthorityState::OrderValid || !payload.is_empty() {
                    return Err(LocalAuthorityError::InvalidState);
                }
                let certificate = if self.fault == LocalAuthorityFault::MalformedCertificateOnce
                    && !self.fault_used
                {
                    self.fault_used = true;
                    MALFORMED_CERTIFICATE
                } else {
                    self.certificate
                };
                self.alternate_links_current = self.alternate_certificate.is_some();
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/pem-certificate-chain"),
                    certificate,
                )
            }
            LOCAL_ALTERNATE_CERTIFICATE_URL => {
                if self.state != LocalAuthorityState::OrderValid || !payload.is_empty() {
                    return Err(LocalAuthorityError::InvalidState);
                }
                reply(
                    out,
                    200,
                    effective,
                    next,
                    None,
                    Some("application/pem-certificate-chain"),
                    self.alternate_certificate
                        .ok_or(LocalAuthorityError::InvalidState)?,
                )
            }
            LOCAL_REVOKE_URL => {
                if self.state != LocalAuthorityState::OrderValid
                    || !contains(payload, "certificate")
                {
                    return Err(LocalAuthorityError::InvalidState);
                }
                self.state = LocalAuthorityState::Revoked;
                reply(out, 200, effective, next, None, None, "")
            }
            _ => Err(LocalAuthorityError::WrongEndpoint),
        }
    }

    fn response_alternate_link(&self, index: usize) -> Option<&str> {
        (self.alternate_links_current && index == 0).then_some(LOCAL_ALTERNATE_CERTIFICATE_URL)
    }
}
fn validate_jws(
    verifier: &mut impl LocalJwsVerifier,
    key: &LocalAccountKey,
    url: &str,
    body: &[u8],
    nonce: &str,
    live: bool,
    payload: &mut [u8; 8192],
) -> Result<(usize, bool), LocalAuthorityError> {
    if !live {
        return Err(LocalAuthorityError::InvalidNonce);
    }
    let text = core::str::from_utf8(body).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let (protected64, payload64, signature64) = jws_fields(text)?;
    let mut protected = [0u8; 3072];
    let protected = decode_base64url(protected64, &mut protected)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    let protected =
        core::str::from_utf8(protected).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let jwk_form = url == LOCAL_NEW_ACCOUNT_URL;
    let payload_len = decode_base64url(payload64, payload)
        .map_err(|_| LocalAuthorityError::MalformedJws)?
        .len();
    let offered_key =
        if jwk_form && contains(&payload[..payload_len], r#""onlyReturnExisting":true"#) {
            parse_jwk(protected)?
        } else {
            *key
        };
    if !matches_algorithm(protected, &offered_key)
        || !contains_json_string_field(protected, "nonce", nonce)
        || !contains_json_string_field(protected, "url", url)
        || (jwk_form
            && (!matches_jwk(protected, "\"jwk\":", &offered_key)?
                || contains(protected, "\"kid\":")))
        || (!jwk_form
            && (!contains_json_string_field(protected, "kid", LOCAL_ACCOUNT_URL)
                || contains(protected, "\"jwk\":")))
    {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    verify_jws_signature(verifier, &offered_key, protected64, payload64, signature64)?;
    Ok((payload_len, offered_key == *key))
}

fn matches_algorithm(protected: &str, key: &LocalAccountKey) -> bool {
    let algorithm = core::str::from_utf8(key.jwk().algorithm().name()).unwrap_or("");
    contains_json_string_field(protected, "alg", algorithm)
}

fn matches_jwk(
    json: &str,
    marker: &str,
    key: &LocalAccountKey,
) -> Result<bool, LocalAuthorityError> {
    let mut canonical = [0; MAX_JWK_JSON];
    let canonical = key
        .jwk()
        .canonical_json(&mut canonical)
        .map_err(|_| LocalAuthorityError::InvalidProtectedHeader)?;
    Ok(json
        .split_once(marker)
        .is_some_and(|(_, value)| value.as_bytes().starts_with(canonical)))
}

fn verify_jws_signature(
    verifier: &mut impl LocalJwsVerifier,
    key: &LocalAccountKey,
    protected64: &str,
    payload64: &str,
    signature64: &str,
) -> Result<(), LocalAuthorityError> {
    let mut signature = [0; MAX_RSA_SIGNATURE_BYTES];
    let signature = decode_base64url(signature64, &mut signature)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    if signature.len() != key.jwk().signature_len() {
        return Err(LocalAuthorityError::MalformedJws);
    }
    let mut digest = Sha256::new();
    digest.update(protected64.as_bytes());
    digest.update(b".");
    digest.update(payload64.as_bytes());
    if !verifier.verify(&key.0, &digest.finalize(), signature) {
        return Err(LocalAuthorityError::InvalidSignature);
    }
    Ok(())
}
fn jws_fields(text: &str) -> Result<(&str, &str, &str), LocalAuthorityError> {
    let rest = text
        .strip_prefix("{\"protected\":\"")
        .ok_or(LocalAuthorityError::MalformedJws)?;
    let (p, rest) = rest
        .split_once("\",\"payload\":\"")
        .ok_or(LocalAuthorityError::MalformedJws)?;
    let (d, rest) = rest
        .split_once("\",\"signature\":\"")
        .ok_or(LocalAuthorityError::MalformedJws)?;
    let s = rest
        .strip_suffix("\"}")
        .ok_or(LocalAuthorityError::MalformedJws)?;
    Ok((p, d, s))
}
fn canonical_endpoint(value: &str) -> Option<&'static str> {
    Some(match value {
        LOCAL_NEW_ACCOUNT_URL => LOCAL_NEW_ACCOUNT_URL,
        LOCAL_ACCOUNT_URL => LOCAL_ACCOUNT_URL,
        LOCAL_NEW_ORDER_URL => LOCAL_NEW_ORDER_URL,
        LOCAL_ORDER_URL => LOCAL_ORDER_URL,
        LOCAL_AUTHORIZATION_URL => LOCAL_AUTHORIZATION_URL,
        LOCAL_CHALLENGE_URL => LOCAL_CHALLENGE_URL,
        LOCAL_FINALIZE_URL => LOCAL_FINALIZE_URL,
        LOCAL_CERTIFICATE_URL => LOCAL_CERTIFICATE_URL,
        LOCAL_ALTERNATE_CERTIFICATE_URL => LOCAL_ALTERNATE_CERTIFICATE_URL,
        LOCAL_REVOKE_URL => LOCAL_REVOKE_URL,
        LOCAL_KEY_CHANGE_URL => LOCAL_KEY_CHANGE_URL,
        _ => return None,
    })
}
fn validate_key_change(
    verifier: &mut impl LocalJwsVerifier,
    old_key: &LocalAccountKey,
    body: &[u8],
) -> Result<LocalAccountKey, LocalAuthorityError> {
    let text = core::str::from_utf8(body).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let (protected64, payload64, signature64) = jws_fields(text)?;
    let mut protected_buffer = [0u8; 3072];
    let protected = decode_base64url(protected64, &mut protected_buffer)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    let protected =
        core::str::from_utf8(protected).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let new_key = parse_jwk(protected)?;
    if new_key == *old_key
        || !contains_json_string_field(protected, "url", LOCAL_KEY_CHANGE_URL)
        || !matches_jwk(protected, "\"jwk\":", &new_key)?
        || contains(protected, "\"kid\":")
        || contains(protected, "\"nonce\":")
    {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    let mut payload_buffer = [0u8; 3072];
    let inner_payload = decode_base64url(payload64, &mut payload_buffer)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    let inner_payload =
        core::str::from_utf8(inner_payload).map_err(|_| LocalAuthorityError::MalformedJws)?;
    if !contains_json_string_field(inner_payload, "account", LOCAL_ACCOUNT_URL)
        || !matches_jwk(inner_payload, "\"oldKey\":", old_key)?
    {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    verify_jws_signature(verifier, &new_key, protected64, payload64, signature64)?;
    Ok(new_key)
}

fn parse_jwk(protected: &str) -> Result<LocalAccountKey, LocalAuthorityError> {
    if json_string_field(protected, "alg")? != "RS256" {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    let mut modulus = [0; MAX_RSA_SIGNATURE_BYTES];
    let mut exponent = [0; 4];
    let modulus = decode_key_field(protected, "n", &mut modulus)?;
    let exponent = decode_key_field(protected, "e", &mut exponent)?;
    RsaJwk::from_components(modulus, exponent)
        .map(Into::into)
        .map_err(|_| LocalAuthorityError::InvalidProtectedHeader)
}

fn decode_key_field<'a>(
    protected: &str,
    field: &str,
    output: &'a mut [u8],
) -> Result<&'a [u8], LocalAuthorityError> {
    decode_base64url(json_string_field(protected, field)?, output)
        .map_err(|_| LocalAuthorityError::InvalidProtectedHeader)
}
fn validate_external_account_binding(
    verifier: &mut impl LocalJwsVerifier,
    account_key: &LocalAccountKey,
    account_payload: &[u8],
) -> Result<(), LocalAuthorityError> {
    let text =
        core::str::from_utf8(account_payload).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let binding = text
        .split_once("\"externalAccountBinding\":")
        .and_then(|(_, value)| value.strip_suffix('}'))
        .ok_or(LocalAuthorityError::InvalidProtectedHeader)?;
    let (protected64, payload64, signature64) = jws_fields(binding)?;
    let mut protected_buffer = [0u8; 2048];
    let protected = decode_base64url(protected64, &mut protected_buffer)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    let protected =
        core::str::from_utf8(protected).map_err(|_| LocalAuthorityError::MalformedJws)?;
    if !contains(protected, "\"alg\":\"HS256\"")
        || !contains_json_string_field(protected, "kid", LOCAL_EAB_KEY_IDENTIFIER)
        || !contains_json_string_field(protected, "url", LOCAL_NEW_ACCOUNT_URL)
        || contains(protected, "\"jwk\":")
    {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    let mut payload_buffer = [0u8; 2048];
    let payload = decode_base64url(payload64, &mut payload_buffer)
        .map_err(|_| LocalAuthorityError::MalformedJws)?;
    let payload = core::str::from_utf8(payload).map_err(|_| LocalAuthorityError::MalformedJws)?;
    let mut canonical = [0; MAX_JWK_JSON];
    let canonical = account_key
        .jwk()
        .canonical_json(&mut canonical)
        .map_err(|_| LocalAuthorityError::InvalidProtectedHeader)?;
    if payload.as_bytes() != canonical {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    let mut mac = [0u8; 32];
    if decode_base64url(signature64, &mut mac)
        .map_err(|_| LocalAuthorityError::MalformedJws)?
        .len()
        != mac.len()
    {
        return Err(LocalAuthorityError::MalformedJws);
    }
    let mut digest = Sha256::new();
    digest.update(protected64.as_bytes());
    digest.update(b".");
    digest.update(payload64.as_bytes());
    if !verifier.verify_eab(LOCAL_EAB_KEY_IDENTIFIER, &digest.finalize(), &mac) {
        return Err(LocalAuthorityError::InvalidSignature);
    }
    Ok(())
}
fn json_string_field<'a>(source: &'a str, name: &str) -> Result<&'a str, LocalAuthorityError> {
    let mut prefix = [0u8; 260];
    let required = name.len().saturating_add(4);
    let Some(out) = prefix.get_mut(..required) else {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    };
    out[0] = b'"';
    out[1..1 + name.len()].copy_from_slice(name.as_bytes());
    out[1 + name.len()..].copy_from_slice(b"\":\"");
    let at = source
        .as_bytes()
        .windows(out.len())
        .position(|window| window == out)
        .ok_or(LocalAuthorityError::InvalidProtectedHeader)?
        + out.len();
    let rest = source
        .get(at..)
        .ok_or(LocalAuthorityError::InvalidProtectedHeader)?;
    let end = rest
        .find('"')
        .ok_or(LocalAuthorityError::InvalidProtectedHeader)?;
    if end == 0 || rest[..end].contains(['\\', '"']) {
        return Err(LocalAuthorityError::InvalidProtectedHeader);
    }
    Ok(&rest[..end])
}
fn order_body(identifier: LocalAuthorityIdentifier, state: LocalAuthorityState) -> &'static str {
    match (identifier, state) {
        (LocalAuthorityIdentifier::Dns, LocalAuthorityState::OrderPending) => ORDER_PENDING,
        (LocalAuthorityIdentifier::Dns, LocalAuthorityState::AuthorizationValid) => ORDER_READY,
        (LocalAuthorityIdentifier::Dns, LocalAuthorityState::OrderValid) => ORDER_VALID,
        (LocalAuthorityIdentifier::Ip, LocalAuthorityState::OrderPending) => ORDER_IP_PENDING,
        (LocalAuthorityIdentifier::Ip, LocalAuthorityState::AuthorizationValid) => ORDER_IP_READY,
        (LocalAuthorityIdentifier::Ip, LocalAuthorityState::OrderValid) => ORDER_IP_VALID,
        _ => ORDER_PENDING,
    }
}
fn authorization_body(
    identifier: LocalAuthorityIdentifier,
    challenge: LocalAuthorityChallenge,
    valid: bool,
) -> &'static str {
    if identifier == LocalAuthorityIdentifier::Ip {
        return if valid {
            AUTH_IP_VALID
        } else {
            AUTH_IP_PENDING
        };
    }
    match (challenge, valid) {
        (LocalAuthorityChallenge::Http01, false) => AUTH_PENDING,
        (LocalAuthorityChallenge::Http01, true) => AUTH_VALID,
        (LocalAuthorityChallenge::TlsAlpn01, false) => AUTH_TLS_ALPN_PENDING,
        (LocalAuthorityChallenge::TlsAlpn01, true) => AUTH_TLS_ALPN_VALID,
        (LocalAuthorityChallenge::Dns01, false) => AUTH_DNS_PENDING,
        (LocalAuthorityChallenge::Dns01, true) => AUTH_DNS_VALID,
    }
}
fn contains(source: impl AsRef<[u8]>, needle: impl AsRef<[u8]>) -> bool {
    let s = source.as_ref();
    let n = needle.as_ref();
    !n.is_empty() && s.windows(n.len()).any(|w| w == n)
}
fn contains_json_string_field(source: &str, name: &str, value: &str) -> bool {
    let mut field = [0u8; 2120];
    let required = name.len().saturating_add(value.len()).saturating_add(5);
    let Some(out) = field.get_mut(..required) else {
        return false;
    };
    out[0] = b'"';
    out[1..1 + name.len()].copy_from_slice(name.as_bytes());
    out[1 + name.len()..4 + name.len()].copy_from_slice(b"\":\"");
    out[4 + name.len()..4 + name.len() + value.len()].copy_from_slice(value.as_bytes());
    out[required - 1] = b'"';
    contains(source, out)
}
fn reply<'a>(
    out: &mut [u8],
    status: u16,
    effective: &'static str,
    nonce: Option<&'static str>,
    location: Option<&'static str>,
    content: Option<&'static str>,
    body: &str,
) -> Result<AcmeTransportResponse<'a>, LocalAuthorityError> {
    if out.len() < body.len() {
        return Err(LocalAuthorityError::OutputTooSmall);
    }
    out[..body.len()].copy_from_slice(body.as_bytes());
    Ok(AcmeTransportResponse {
        status,
        effective_url: effective,
        replay_nonce: nonce,
        retry_after: None,
        location,
        content_type: content,
        body_length: body.len(),
    })
}
fn reply_with_retry<'a>(
    out: &mut [u8],
    status: u16,
    effective: &'static str,
    nonce: Option<&'static str>,
    retry_after: &'static str,
    content: Option<&'static str>,
    body: &str,
) -> Result<AcmeTransportResponse<'a>, LocalAuthorityError> {
    let mut response = reply(out, status, effective, nonce, None, content, body)?;
    response.retry_after = Some(retry_after);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AcmeExchange, AcmeJwsSigner, ApprovedAcmeJwsDigest, ApprovedEabMac,
        ExternalAccountMac, ProtectedKey, fetch_directory, post_jws,
        write_external_account_binding, write_key_change_inner_jws, write_new_account_payload,
    };
    struct Verifier;
    impl LocalJwsVerifier for Verifier {
        fn verify(&mut self, _: &RsaJwk, d: &[u8; 32], s: &[u8]) -> bool {
            *d != [0; 32] && s == [1; 384]
        }
        fn verify_eab(&mut self, kid: &str, digest: &[u8; 32], mac: &[u8; 32]) -> bool {
            kid == LOCAL_EAB_KEY_IDENTIFIER && *digest != [0; 32] && *mac == [2; 32]
        }
    }
    struct Signer;
    impl AcmeJwsSigner for Signer {
        fn jws_algorithm(&self) -> crate::AcmeJwsAlgorithm {
            crate::AcmeJwsAlgorithm::Rs256
        }

        fn sign_acme_jws(
            &mut self,
            _: &ApprovedAcmeJwsDigest,
        ) -> Result<crate::AcmeJwsSignature, crate::JoseError> {
            crate::AcmeJwsSignature::from_rs256(&[1; 384])
        }
    }
    struct EabMac;
    impl ExternalAccountMac for EabMac {
        fn mac_external_account_binding(
            &mut self,
            _: &ApprovedEabMac,
            _: &[u8],
        ) -> Result<[u8; 32], crate::JoseError> {
            Ok([2; 32])
        }
    }
    struct BadEabMac;
    impl ExternalAccountMac for BadEabMac {
        fn mac_external_account_binding(
            &mut self,
            _: &ApprovedEabMac,
            _: &[u8],
        ) -> Result<[u8; 32], crate::JoseError> {
            Ok([3; 32])
        }
    }
    fn key() -> RsaJwk {
        crate::test_rsa_jwk(1)
    }
    fn url(v: &str) -> crate::AcmeUrl {
        crate::AcmeUrl::parse(v, false).unwrap()
    }
    #[test]
    fn complete_deterministic_transport_flow_and_bad_nonce_retry() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let mut exchange = AcmeExchange::new(1, directory_url);
        let mut authority = DeterministicAcmeAuthority::new(Verifier, key());
        let mut response = [0u8; 65536];
        let directory = fetch_directory(
            &directory_url,
            1,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        assert_eq!(directory.new_order.as_str(), LOCAL_NEW_ORDER_URL);
        authority.inject(LocalAuthorityFault::BadNonceOnce);
        let mut signer = Signer;
        let mut jws = [0u8; 49152];
        let public_key = key();
        let account = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&public_key),
            b"{}",
            0,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(account.metadata.status, 201);
        let kid = url(LOCAL_ACCOUNT_URL);
        authority.inject(LocalAuthorityFault::RateLimitOrderOnce);
        let limited = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_order,
            ProtectedKey::Kid(&kid),
            br#"{"identifiers":[{"type":"dns","value":"git.example"}],"profile":"classic"}"#,
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(limited.metadata.status, 429);
        assert!(limited.metadata.has_retry_after);
        assert!(limited.problem.is_some());
        for (endpoint, payload, status) in [
            (
                LOCAL_NEW_ORDER_URL,
                br#"{"identifiers":[{"type":"dns","value":"git.example"}],"profile":"classic"}"#
                    .as_slice(),
                201,
            ),
            (LOCAL_AUTHORIZATION_URL, b"".as_slice(), 200),
            (LOCAL_CHALLENGE_URL, b"{}".as_slice(), 200),
            (LOCAL_ORDER_URL, b"".as_slice(), 200),
            (LOCAL_FINALIZE_URL, br#"{"csr":"AA"}"#.as_slice(), 200),
            (LOCAL_CERTIFICATE_URL, b"".as_slice(), 200),
            (LOCAL_REVOKE_URL, br#"{"certificate":"AA"}"#.as_slice(), 200),
        ] {
            let result = post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &url(endpoint),
                ProtectedKey::Kid(&kid),
                payload,
                1,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .unwrap();
            assert_eq!(result.metadata.status, status)
        }
        assert_eq!(authority.state(), LocalAuthorityState::Revoked);
        assert!(jws.iter().all(|b| *b == 0));
    }

    #[test]
    fn existing_account_lookup_update_and_deactivation_are_explicit() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let mut exchange = AcmeExchange::new(2, directory_url);
        let public_key = key();
        let mut authority = DeterministicAcmeAuthority::new(Verifier, public_key);
        let mut response = [0u8; 65_536];
        let mut jws = [0u8; 49_152];
        let directory = fetch_directory(
            &directory_url,
            2,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let mut signer = Signer;
        let created = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&public_key),
            b"{}",
            0,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(created.metadata.status, 201);
        let recovered = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&public_key),
            br#"{"onlyReturnExisting":true}"#,
            0,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(recovered.metadata.status, 200);
        assert_eq!(
            recovered.metadata.location.unwrap().as_str(),
            LOCAL_ACCOUNT_URL
        );
        let account_url = url(LOCAL_ACCOUNT_URL);
        let updated = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &account_url,
            ProtectedKey::Kid(&account_url),
            br#"{"contact":["mailto:owner@example.test"]}"#,
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(updated.metadata.status, 200);
        let deactivated = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &account_url,
            ProtectedKey::Kid(&account_url),
            br#"{"status":"deactivated"}"#,
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(deactivated.metadata.status, 200);
        assert_eq!(authority.state(), LocalAuthorityState::AccountDeactivated);
    }

    #[test]
    fn key_rollover_verifies_nested_jws_and_replaces_account_key() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let mut exchange = AcmeExchange::new(3, directory_url);
        let old_key = key();
        let new_key = crate::test_rsa_jwk(2);
        let mut authority = DeterministicAcmeAuthority::new(Verifier, old_key);
        let mut response = [0u8; 65_536];
        let mut outer = [0u8; 49_152];
        let directory = fetch_directory(
            &directory_url,
            3,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let mut signer = Signer;
        post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&old_key),
            b"{}",
            0,
            &mut signer,
            &mut response,
            &mut outer,
        )
        .unwrap();
        let account_url = url(LOCAL_ACCOUNT_URL);
        let key_change_url = url(LOCAL_KEY_CHANGE_URL);
        let mut inner = [0u8; 8192];
        let inner_len = write_key_change_inner_jws(
            &new_key,
            &old_key,
            &account_url,
            &key_change_url,
            3,
            2,
            &mut signer,
            &mut inner,
        )
        .unwrap()
        .len();
        let rolled = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &key_change_url,
            ProtectedKey::Kid(&account_url),
            &inner[..inner_len],
            1,
            &mut signer,
            &mut response,
            &mut outer,
        )
        .unwrap();
        assert_eq!(rolled.metadata.status, 200);
        assert!(authority.account_key() == new_key.into());
    }

    #[test]
    fn required_external_account_binding_is_verified_and_key_bound() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let public_key = key();
        let mut authority = DeterministicAcmeAuthority::new(Verifier, public_key)
            .require_external_account_binding();
        let mut exchange = AcmeExchange::new(4, directory_url);
        let mut response = [0u8; 65_536];
        let mut jws = [0u8; 49_152];
        let directory = fetch_directory(
            &directory_url,
            4,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        assert!(directory.external_account_required);
        let mut signer = Signer;
        assert!(
            post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &directory.new_account,
                crate::ProtectedKey::RsaJwk(&public_key),
                b"{}",
                0,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .is_err()
        );
        let mut bad_binding = [0u8; 8192];
        let bad_binding_len = write_external_account_binding(
            LOCAL_EAB_KEY_IDENTIFIER,
            &directory.new_account,
            &public_key,
            directory.generation,
            &mut BadEabMac,
            &mut bad_binding,
        )
        .unwrap()
        .len();
        let bad_binding = core::str::from_utf8(&bad_binding[..bad_binding_len]).unwrap();
        let mut bad_payload = [0u8; 12_000];
        let bad_payload_len =
            write_new_account_payload(&[], true, false, Some(bad_binding), &mut bad_payload)
                .unwrap()
                .len();
        assert!(
            post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &directory.new_account,
                crate::ProtectedKey::RsaJwk(&public_key),
                &bad_payload[..bad_payload_len],
                0,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .is_err()
        );
        let mut binding = [0u8; 8192];
        let binding_len = write_external_account_binding(
            LOCAL_EAB_KEY_IDENTIFIER,
            &directory.new_account,
            &public_key,
            directory.generation,
            &mut EabMac,
            &mut binding,
        )
        .unwrap()
        .len();
        let binding = core::str::from_utf8(&binding[..binding_len]).unwrap();
        let mut payload = [0u8; 12_000];
        let payload_len = write_new_account_payload(&[], true, false, Some(binding), &mut payload)
            .unwrap()
            .len();
        let created = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&public_key),
            &payload[..payload_len],
            0,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert_eq!(created.metadata.status, 201);
        assert_eq!(authority.state(), LocalAuthorityState::AccountValid);
    }

    #[test]
    fn authority_advertises_each_exact_supported_challenge() {
        for (challenge, expected) in [
            (LocalAuthorityChallenge::Http01, "\"type\":\"http-01\""),
            (
                LocalAuthorityChallenge::TlsAlpn01,
                "\"type\":\"tls-alpn-01\"",
            ),
            (LocalAuthorityChallenge::Dns01, "\"type\":\"dns-01\""),
        ] {
            let directory_url = url(LOCAL_DIRECTORY_URL);
            let public_key = key();
            let mut authority =
                DeterministicAcmeAuthority::new(Verifier, public_key).with_challenge(challenge);
            let mut exchange = AcmeExchange::new(5, directory_url);
            let mut response = [0u8; 65_536];
            let mut jws = [0u8; 49_152];
            let directory = fetch_directory(
                &directory_url,
                5,
                &mut exchange,
                &mut authority,
                &mut response,
            )
            .unwrap();
            let mut signer = Signer;
            post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &directory.new_account,
                crate::ProtectedKey::RsaJwk(&public_key),
                b"{}",
                0,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .unwrap();
            let account = url(LOCAL_ACCOUNT_URL);
            post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &directory.new_order,
                ProtectedKey::Kid(&account),
                br#"{"identifiers":[{"type":"dns","value":"git.example"}],"profile":"classic"}"#,
                1,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .unwrap();
            let authorization = post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &url(LOCAL_AUTHORIZATION_URL),
                ProtectedKey::Kid(&account),
                b"",
                1,
                &mut signer,
                &mut response,
                &mut jws,
            )
            .unwrap();
            let body =
                core::str::from_utf8(&response[..authorization.metadata.body_length]).unwrap();
            assert!(body.contains(expected));
        }
    }

    #[test]
    fn authority_issues_type_bound_ip_order_and_http_authorization() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let public_key = key();
        let mut authority = DeterministicAcmeAuthority::new(Verifier, public_key)
            .with_identifier(LocalAuthorityIdentifier::Ip);
        let mut exchange = AcmeExchange::new(5, directory_url);
        let mut response = [0u8; 65_536];
        let mut jws = [0u8; 49_152];
        let directory = fetch_directory(
            &directory_url,
            5,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let mut signer = Signer;
        post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_account,
            crate::ProtectedKey::RsaJwk(&public_key),
            b"{}",
            0,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        let account = url(LOCAL_ACCOUNT_URL);
        let order = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &directory.new_order,
            ProtectedKey::Kid(&account),
            br#"{"identifiers":[{"type":"ip","value":"192.0.2.1"}],"profile":"classic"}"#,
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        let body = core::str::from_utf8(&response[..order.metadata.body_length]).unwrap();
        let identifier =
            crate::AcmeIdentifier::Ip(crate::IpIdentifier::parse("192.0.2.1").unwrap());
        assert!(
            crate::parse_order_response(
                body,
                directory.new_order.origin(),
                &[identifier],
                "classic"
            )
            .is_ok()
        );
        let authorization = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &url(LOCAL_AUTHORIZATION_URL),
            ProtectedKey::Kid(&account),
            b"",
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        let body = core::str::from_utf8(&response[..authorization.metadata.body_length]).unwrap();
        let parsed =
            crate::parse_authorization_response(body, directory.new_order.origin(), identifier)
                .unwrap();
        assert!(parsed.identifier == identifier);
        assert!(parsed.challenges().next().unwrap().kind == crate::ChallengeKind::Http01);
    }

    #[test]
    fn stale_contradictory_and_malformed_faults_are_deterministic() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let mut exchange = AcmeExchange::new(6, directory_url);
        let mut authority = DeterministicAcmeAuthority::new(Verifier, key());
        let mut response = [0u8; 65_536];
        let mut jws = [0u8; 49_152];
        let directory = fetch_directory(
            &directory_url,
            6,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let account = url(LOCAL_ACCOUNT_URL);
        let mut signer = Signer;
        authority.state = LocalAuthorityState::AuthorizationValid;
        authority.inject(LocalAuthorityFault::StaleAuthorizationOnce);
        let stale = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &url(LOCAL_AUTHORIZATION_URL),
            ProtectedKey::Kid(&account),
            b"",
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        let body = core::str::from_utf8(&response[..stale.metadata.body_length]).unwrap();
        assert!(body.contains("\"status\":\"pending\""));

        authority.inject(LocalAuthorityFault::ReplayNonceOnce);
        assert!(matches!(
            post_jws(
                &mut exchange,
                &mut authority,
                &directory.new_nonce,
                &url(LOCAL_AUTHORIZATION_URL),
                ProtectedKey::Kid(&account),
                b"",
                1,
                &mut signer,
                &mut response,
                &mut jws,
            ),
            Err(crate::AcmePostError::Transport(
                crate::TransportError::Nonce(crate::NonceError::ReplayDetected)
            ))
        ));

        authority.state = LocalAuthorityState::OrderValid;
        authority.inject(LocalAuthorityFault::ContradictoryOrderOnce);
        let contradictory = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &url(LOCAL_ORDER_URL),
            ProtectedKey::Kid(&account),
            b"",
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        let body = core::str::from_utf8(&response[..contradictory.metadata.body_length]).unwrap();
        assert!(body.contains("\"status\":\"pending\""));

        authority.inject(LocalAuthorityFault::MalformedCertificateOnce);
        let malformed = post_jws(
            &mut exchange,
            &mut authority,
            &directory.new_nonce,
            &url(LOCAL_CERTIFICATE_URL),
            ProtectedKey::Kid(&account),
            b"",
            1,
            &mut signer,
            &mut response,
            &mut jws,
        )
        .unwrap();
        assert!(
            response[..malformed.metadata.body_length]
                .windows(4)
                .any(|w| w == b"A===")
        );
    }

    #[test]
    fn profile_advertisement_change_creates_distinct_generation_bound_identity() {
        let directory_url = url(LOCAL_DIRECTORY_URL);
        let mut exchange = AcmeExchange::new(1, directory_url);
        let mut authority = DeterministicAcmeAuthority::new(Verifier, key());
        authority.inject(LocalAuthorityFault::ProfileAdvertisementChanges);
        let mut response = [0u8; 65_536];
        let first = fetch_directory(
            &directory_url,
            1,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let classic = first.profiles().next().unwrap().profile;
        assert_eq!(classic.name(), "classic");
        assert_eq!(classic.directory_generation(), 1);

        exchange.replace_directory(2, directory_url);
        let second = fetch_directory(
            &directory_url,
            2,
            &mut exchange,
            &mut authority,
            &mut response,
        )
        .unwrap();
        let shortlived = second.profiles().next().unwrap().profile;
        assert_eq!(shortlived.name(), "shortlived");
        assert_eq!(shortlived.directory_generation(), 2);
        assert!(classic != shortlived);
        assert!(!second.profiles().any(|profile| profile.profile == classic));
    }
}
