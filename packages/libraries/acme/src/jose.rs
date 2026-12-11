use crate::{AcmeUrl, ReplayNonce, encode_base64url};
use mrml_crypto::Sha256;

pub const MAX_JWS_PAYLOAD: usize = 16 * 1024;
pub const MAX_RSA_SIGNATURE_BYTES: usize = 512;
const MAX_RSA_BASE64URL: usize = (MAX_RSA_SIGNATURE_BYTES * 4).div_ceil(3);
pub(crate) const MAX_JWK_JSON: usize = 736;
const MAX_PROTECTED_JSON: usize = 3072;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoseError {
    OutputTooSmall,
    PayloadTooLarge,
    InvalidSignature,
    SigningUnavailable,
    LengthOverflow,
    InvalidPublicKey,
    InvalidJsonString,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct JwkThumbprint(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcmeJwsAlgorithm {
    Rs256,
}

impl AcmeJwsAlgorithm {
    pub(crate) fn name(self) -> &'static [u8] {
        match self {
            Self::Rs256 => b"RS256",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RsaJwk {
    modulus: [u8; MAX_RSA_SIGNATURE_BYTES],
    modulus_len: u16,
    exponent: u32,
}

impl RsaJwk {
    pub fn from_components(modulus: &[u8], exponent: &[u8]) -> Result<Self, JoseError> {
        if !matches!(modulus.len(), 256 | 384 | 512)
            || modulus[0] & 0x80 == 0
            || modulus[modulus.len() - 1] & 1 == 0
            || exponent.is_empty()
            || exponent.len() > 4
            || exponent[0] == 0
        {
            return Err(JoseError::InvalidPublicKey);
        }
        let mut exponent_bytes = [0; 4];
        exponent_bytes[4 - exponent.len()..].copy_from_slice(exponent);
        let exponent = u32::from_be_bytes(exponent_bytes);
        if exponent < 3 || exponent & 1 == 0 {
            return Err(JoseError::InvalidPublicKey);
        }
        let mut bytes = [0; MAX_RSA_SIGNATURE_BYTES];
        bytes[..modulus.len()].copy_from_slice(modulus);
        Ok(Self {
            modulus: bytes,
            modulus_len: modulus.len() as u16,
            exponent,
        })
    }

    pub fn modulus(&self) -> &[u8] {
        &self.modulus[..usize::from(self.modulus_len)]
    }

    pub fn exponent(&self) -> ([u8; 4], usize) {
        (
            self.exponent.to_be_bytes(),
            (self.exponent.leading_zeros() / 8) as usize,
        )
    }

    pub fn thumbprint(&self) -> Result<JwkThumbprint, JoseError> {
        AccountJwk(self).thumbprint()
    }
}

/// RSA account authentication uses a separate key from the certificate.
#[derive(Clone, Copy)]
pub struct AccountJwk<'a>(&'a RsaJwk);

impl<'a> From<&'a RsaJwk> for AccountJwk<'a> {
    fn from(key: &'a RsaJwk) -> Self {
        Self(key)
    }
}

impl<'a> AccountJwk<'a> {
    pub fn thumbprint(self) -> Result<JwkThumbprint, JoseError> {
        let mut bytes = [0; MAX_JWK_JSON];
        Ok(JwkThumbprint(Sha256::digest(
            self.canonical_json(&mut bytes)?,
        )))
    }

    pub(crate) fn canonical_json(self, output: &mut [u8]) -> Result<&[u8], JoseError> {
        let mut writer = Writer::new(output);
        self.write_json(&mut writer)?;
        let len = writer.len;
        Ok(&output[..len])
    }

    pub fn protected_key(self) -> ProtectedKey<'a> {
        ProtectedKey::RsaJwk(self.0)
    }

    pub fn algorithm(self) -> AcmeJwsAlgorithm {
        AcmeJwsAlgorithm::Rs256
    }

    pub(crate) fn signature_len(self) -> usize {
        self.0.modulus().len()
    }

    fn write_json(self, writer: &mut Writer<'_>) -> Result<(), JoseError> {
        let (exponent, start) = self.0.exponent();
        writer.push(b"{\"e\":\"")?;
        writer.base64url(&exponent[start..])?;
        writer.push(b"\",\"kty\":\"RSA\",\"n\":\"")?;
        writer.base64url(self.0.modulus())?;
        writer.push(b"\"}")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct AcmeJwsSignature {
    algorithm: AcmeJwsAlgorithm,
    bytes: [u8; MAX_RSA_SIGNATURE_BYTES],
    len: u16,
}

impl AcmeJwsSignature {
    pub fn from_rs256(raw: &[u8]) -> Result<Self, JoseError> {
        if !matches!(raw.len(), 256 | 384 | 512) {
            return Err(JoseError::InvalidSignature);
        }
        let mut bytes = [0; MAX_RSA_SIGNATURE_BYTES];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            algorithm: AcmeJwsAlgorithm::Rs256,
            bytes,
            len: raw.len() as u16,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy)]
pub enum ProtectedKey<'a> {
    RsaJwk(&'a RsaJwk),
    Kid(&'a AcmeUrl),
}

pub struct ApprovedAcmeJwsDigest {
    digest: [u8; 32],
    algorithm: AcmeJwsAlgorithm,
    pub directory_generation: u64,
    pub account_generation: u64,
}
impl ApprovedAcmeJwsDigest {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn algorithm(&self) -> AcmeJwsAlgorithm {
        self.algorithm
    }
}
pub trait AcmeJwsSigner {
    fn jws_algorithm(&self) -> AcmeJwsAlgorithm;

    fn sign_acme_jws(
        &mut self,
        approved: &ApprovedAcmeJwsDigest,
    ) -> Result<AcmeJwsSignature, JoseError>;
}

pub trait AcmeJwsEnvelopeWriter {
    fn write_acme_jws<'a>(
        &mut self,
        key: ProtectedKey<'_>,
        nonce: &ReplayNonce,
        url: &AcmeUrl,
        payload: &[u8],
        directory_generation: u64,
        account_generation: u64,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], JoseError>;
}

impl<T: AcmeJwsSigner> AcmeJwsEnvelopeWriter for T {
    fn write_acme_jws<'a>(
        &mut self,
        key: ProtectedKey<'_>,
        nonce: &ReplayNonce,
        url: &AcmeUrl,
        payload: &[u8],
        directory_generation: u64,
        account_generation: u64,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], JoseError> {
        write_flattened_jws(
            key,
            nonce,
            url,
            payload,
            directory_generation,
            account_generation,
            self,
            output,
        )
    }
}

pub struct ApprovedEabMac {
    protected_and_payload_digest: [u8; 32],
    pub directory_generation: u64,
}

impl ApprovedEabMac {
    pub fn protected_and_payload_digest(&self) -> &[u8; 32] {
        &self.protected_and_payload_digest
    }
}

pub trait ExternalAccountMac {
    fn mac_external_account_binding(
        &mut self,
        approved: &ApprovedEabMac,
        signing_input: &[u8],
    ) -> Result<[u8; 32], JoseError>;
}

struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}
impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }
    fn push(&mut self, bytes: &[u8]) -> Result<(), JoseError> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(JoseError::LengthOverflow)?;
        let target = self
            .out
            .get_mut(self.len..end)
            .ok_or(JoseError::OutputTooSmall)?;
        target.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
    fn json_string(&mut self, value: &str) -> Result<(), JoseError> {
        self.push(b"\"")?;
        for b in value.bytes() {
            match b {
                b'\"' => self.push(b"\\\"")?,
                b'\\' => self.push(b"\\\\")?,
                0..=0x1f => return Err(JoseError::InvalidJsonString),
                _ => self.push(&[b])?,
            }
        }
        self.push(b"\"")
    }

    fn base64url(&mut self, value: &[u8]) -> Result<(), JoseError> {
        let mut encoded = [0; MAX_RSA_BASE64URL];
        let encoded =
            encode_base64url(value, &mut encoded).map_err(|_| JoseError::OutputTooSmall)?;
        self.push(encoded.as_bytes())
    }
}

impl<'a> ProtectedKey<'a> {
    fn account_jwk(self) -> Option<AccountJwk<'a>> {
        match self {
            Self::RsaJwk(key) => Some(key.into()),
            Self::Kid(_) => None,
        }
    }
}

fn protected_json(
    header_key: ProtectedKey<'_>,
    algorithm: AcmeJwsAlgorithm,
    nonce: &ReplayNonce,
    url: &AcmeUrl,
    out: &mut [u8],
) -> Result<usize, JoseError> {
    let mut w = Writer::new(out);
    w.push(b"{\"alg\":\"")?;
    w.push(algorithm.name())?;
    w.push(b"\",")?;
    match header_key {
        ProtectedKey::RsaJwk(jwk) => write_jwk_member(&mut w, jwk.into())?,
        ProtectedKey::Kid(kid) => {
            w.push(b"\"kid\":")?;
            w.json_string(kid.as_str())?;
            w.push(b",")?
        }
    }
    w.push(b"\"nonce\":")?;
    w.json_string(nonce.as_str())?;
    w.push(b",\"url\":")?;
    w.json_string(url.as_str())?;
    w.push(b"}")?;
    Ok(w.len)
}

fn write_jwk_member(writer: &mut Writer<'_>, key: AccountJwk<'_>) -> Result<(), JoseError> {
    writer.push(b"\"jwk\":")?;
    key.write_json(writer)?;
    writer.push(b",")
}

pub fn write_flattened_jws<'a>(
    key: ProtectedKey<'_>,
    nonce: &ReplayNonce,
    url: &AcmeUrl,
    payload: &[u8],
    directory_generation: u64,
    account_generation: u64,
    signer: &mut impl AcmeJwsSigner,
    output: &'a mut [u8],
) -> Result<&'a [u8], JoseError> {
    if payload.len() > MAX_JWS_PAYLOAD {
        return Err(JoseError::PayloadTooLarge);
    }
    let algorithm = signer.jws_algorithm();
    let public_key = key.account_jwk();
    if public_key.is_some_and(|key| key.algorithm() != algorithm) {
        return Err(JoseError::InvalidPublicKey);
    }
    let mut protected = [0u8; MAX_PROTECTED_JSON];
    let protected_len = protected_json(key, algorithm, nonce, url, &mut protected)?;
    let mut payload64 = [0u8; MAX_JWS_PAYLOAD * 2];
    let payload64 =
        encode_base64url(payload, &mut payload64).map_err(|_| JoseError::OutputTooSmall)?;
    sign_envelope(
        &protected[..protected_len],
        payload64,
        algorithm,
        public_key.map(AccountJwk::signature_len),
        directory_generation,
        account_generation,
        signer,
        output,
    )
}

pub fn write_key_change_inner_jws<'a, 'new, 'old>(
    new_key: impl Into<AccountJwk<'new>>,
    old_key: impl Into<AccountJwk<'old>>,
    account_url: &AcmeUrl,
    key_change_url: &AcmeUrl,
    directory_generation: u64,
    account_generation: u64,
    new_key_signer: &mut impl AcmeJwsSigner,
    output: &'a mut [u8],
) -> Result<&'a [u8], JoseError> {
    let new_key = new_key.into();
    let old_key = old_key.into();
    let algorithm = new_key.algorithm();
    if new_key_signer.jws_algorithm() != algorithm {
        return Err(JoseError::InvalidPublicKey);
    }
    let mut protected = [0u8; MAX_PROTECTED_JSON];
    let mut protected_writer = Writer::new(&mut protected);
    protected_writer.push(b"{\"alg\":\"")?;
    protected_writer.push(algorithm.name())?;
    protected_writer.push(b"\",")?;
    write_jwk_member(&mut protected_writer, new_key)?;
    protected_writer.push(b"\"url\":")?;
    protected_writer.json_string(key_change_url.as_str())?;
    protected_writer.push(b"}")?;
    let protected_len = protected_writer.len;

    let mut payload = [0u8; MAX_PROTECTED_JSON];
    let mut payload_writer = Writer::new(&mut payload);
    payload_writer.push(b"{\"account\":")?;
    payload_writer.json_string(account_url.as_str())?;
    payload_writer.push(b",\"oldKey\":")?;
    old_key.write_json(&mut payload_writer)?;
    payload_writer.push(b"}")?;
    let payload_len = payload_writer.len;

    let mut payload64 = [0u8; MAX_PROTECTED_JSON * 2];
    let payload64 = encode_base64url(&payload[..payload_len], &mut payload64)
        .map_err(|_| JoseError::OutputTooSmall)?;
    sign_envelope(
        &protected[..protected_len],
        payload64,
        algorithm,
        Some(new_key.signature_len()),
        directory_generation,
        account_generation,
        new_key_signer,
        output,
    )
}

fn sign_envelope<'a>(
    protected: &[u8],
    payload64: &str,
    algorithm: AcmeJwsAlgorithm,
    signature_len: Option<usize>,
    directory_generation: u64,
    account_generation: u64,
    signer: &mut impl AcmeJwsSigner,
    output: &'a mut [u8],
) -> Result<&'a [u8], JoseError> {
    let mut protected64 = [0u8; MAX_PROTECTED_JSON * 2];
    let protected64 =
        encode_base64url(protected, &mut protected64).map_err(|_| JoseError::OutputTooSmall)?;
    let mut digest = Sha256::new();
    digest.update(protected64.as_bytes());
    digest.update(b".");
    digest.update(payload64.as_bytes());
    let approved = ApprovedAcmeJwsDigest {
        digest: digest.finalize(),
        algorithm,
        directory_generation,
        account_generation,
    };
    let signature = signer.sign_acme_jws(&approved)?;
    if signature.algorithm != algorithm
        || signature_len.is_some_and(|len| len != signature.as_bytes().len())
    {
        return Err(JoseError::InvalidSignature);
    }
    let mut writer = Writer::new(output);
    writer.push(b"{\"protected\":\"")?;
    writer.push(protected64.as_bytes())?;
    writer.push(b"\",\"payload\":\"")?;
    writer.push(payload64.as_bytes())?;
    writer.push(b"\",\"signature\":\"")?;
    writer.base64url(signature.as_bytes())?;
    writer.push(b"\"}")?;
    let length = writer.len;
    Ok(&output[..length])
}

pub fn write_external_account_binding<'a, 'key>(
    key_identifier: &str,
    new_account_url: &AcmeUrl,
    account_key: impl Into<AccountJwk<'key>>,
    directory_generation: u64,
    mac_provider: &mut impl ExternalAccountMac,
    output: &'a mut [u8],
) -> Result<&'a [u8], JoseError> {
    if key_identifier.is_empty() || key_identifier.len() > 256 {
        return Err(JoseError::InvalidJsonString);
    }
    let mut protected = [0u8; 2400];
    let mut protected_writer = Writer::new(&mut protected);
    protected_writer.push(b"{\"alg\":\"HS256\",\"kid\":")?;
    protected_writer.json_string(key_identifier)?;
    protected_writer.push(b",\"url\":")?;
    protected_writer.json_string(new_account_url.as_str())?;
    protected_writer.push(b"}")?;
    let protected_len = protected_writer.len;
    let mut protected64 = [0u8; 3200];
    let protected64 = encode_base64url(&protected[..protected_len], &mut protected64)
        .map_err(|_| JoseError::OutputTooSmall)?;

    let mut payload = [0u8; MAX_JWK_JSON];
    let mut payload_writer = Writer::new(&mut payload);
    account_key.into().write_json(&mut payload_writer)?;
    let payload_len = payload_writer.len;
    let mut payload64 = [0u8; (MAX_JWK_JSON * 4).div_ceil(3)];
    let payload64 = encode_base64url(&payload[..payload_len], &mut payload64)
        .map_err(|_| JoseError::OutputTooSmall)?;

    let signing_length = protected64
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_add(payload64.len()))
        .ok_or(JoseError::LengthOverflow)?;
    let mut signing_input = [0u8; 4200];
    if signing_input.len() < signing_length {
        return Err(JoseError::OutputTooSmall);
    }
    signing_input[..protected64.len()].copy_from_slice(protected64.as_bytes());
    signing_input[protected64.len()] = b'.';
    signing_input[protected64.len() + 1..signing_length].copy_from_slice(payload64.as_bytes());
    let approved = ApprovedEabMac {
        protected_and_payload_digest: Sha256::digest(&signing_input[..signing_length]),
        directory_generation,
    };
    let mac =
        mac_provider.mac_external_account_binding(&approved, &signing_input[..signing_length])?;
    let mut mac64 = [0u8; 43];
    let mac64 = encode_base64url(&mac, &mut mac64).map_err(|_| JoseError::OutputTooSmall)?;
    let mut writer = Writer::new(output);
    writer.push(b"{\"protected\":\"")?;
    writer.push(protected64.as_bytes())?;
    writer.push(b"\",\"payload\":\"")?;
    writer.push(payload64.as_bytes())?;
    writer.push(b"\",\"signature\":\"")?;
    writer.push(mac64.as_bytes())?;
    writer.push(b"\"}")?;
    let length = writer.len;
    Ok(&output[..length])
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Signer {
        seen: Option<[u8; 32]>,
    }
    impl AcmeJwsSigner for Signer {
        fn jws_algorithm(&self) -> crate::AcmeJwsAlgorithm {
            crate::AcmeJwsAlgorithm::Rs256
        }

        fn sign_acme_jws(
            &mut self,
            a: &ApprovedAcmeJwsDigest,
        ) -> Result<crate::AcmeJwsSignature, JoseError> {
            self.seen = Some(*a.digest());
            crate::AcmeJwsSignature::from_rs256(&[1; 384])
        }
    }
    struct Eab([u8; 32]);
    impl ExternalAccountMac for Eab {
        fn mac_external_account_binding(
            &mut self,
            approved: &ApprovedEabMac,
            input: &[u8],
        ) -> Result<[u8; 32], JoseError> {
            assert_eq!(
                approved.protected_and_payload_digest(),
                &Sha256::digest(input)
            );
            Ok(mrml_crypto::hmac_sha256(&self.0, &[input]))
        }
    }
    #[test]
    fn thumbprint_matches_independent_rsa_fixture() {
        let jwk = crate::test_rsa_jwk(1);
        let mut encoded = [0u8; 43];
        assert_eq!(
            encode_base64url(&jwk.thumbprint().unwrap().0, &mut encoded).unwrap(),
            "I51evtNn1INkg9CFgYR3BV8ZhH7_X2He-N4NnkgzI3M"
        );
    }
    #[test]
    fn writes_jwk_then_kid_forms_without_both() {
        let jwk = crate::test_rsa_jwk(1);
        let nonce = ReplayNonce::parse("nonce-1").unwrap();
        let url = AcmeUrl::parse("https://ca.example/acme/new-order", false).unwrap();
        let mut signer = Signer { seen: None };
        let mut out = [0u8; 4096];
        let jws = write_flattened_jws(
            crate::ProtectedKey::RsaJwk(&jwk),
            &nonce,
            &url,
            b"{}",
            7,
            3,
            &mut signer,
            &mut out,
        )
        .unwrap();
        let text = core::str::from_utf8(jws).unwrap();
        assert!(text.contains("protected"));
        assert!(!text.contains("kid"));
        assert!(signer.seen.is_some());

        let kid = AcmeUrl::parse("https://ca.example/acme/account/7", false).unwrap();
        let jws = write_flattened_jws(
            ProtectedKey::Kid(&kid),
            &nonce,
            &url,
            b"{}",
            7,
            3,
            &mut signer,
            &mut out,
        )
        .unwrap();
        let text = core::str::from_utf8(jws).unwrap();
        let encoded = text
            .strip_prefix("{\"protected\":\"")
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let mut decoded = [0u8; MAX_PROTECTED_JSON];
        let protected = crate::decode_base64url(encoded, &mut decoded).unwrap();
        let protected = core::str::from_utf8(protected).unwrap();
        assert!(protected.contains("\"kid\":"));
        assert!(!protected.contains("\"jwk\":"));

        let inner = write_key_change_inner_jws(
            &jwk,
            &jwk,
            &kid,
            &AcmeUrl::parse("https://ca.example/acme/key-change", false).unwrap(),
            7,
            3,
            &mut signer,
            &mut out,
        )
        .unwrap();
        let inner = core::str::from_utf8(inner).unwrap();
        let mut fields = inner.split('"');
        let protected64 = fields.nth(3).unwrap();
        let payload64 = fields.nth(3).unwrap();
        let mut decoded = [0u8; MAX_PROTECTED_JSON];
        let decoded_protected = crate::decode_base64url(protected64, &mut decoded).unwrap();
        let decoded_protected = core::str::from_utf8(decoded_protected).unwrap();
        assert!(decoded_protected.contains("\"jwk\":"));
        assert!(!decoded_protected.contains("\"nonce\":"));
        assert!(!decoded_protected.contains("\"kid\":"));
        let mut decoded = [0u8; MAX_PROTECTED_JSON];
        let decoded_payload = crate::decode_base64url(payload64, &mut decoded).unwrap();
        let decoded_payload = core::str::from_utf8(decoded_payload).unwrap();
        assert!(decoded_payload.contains("\"account\":"));
        assert!(decoded_payload.contains("\"oldKey\":"));
    }

    #[test]
    fn rejects_malformed_rs256_lengths() {
        for length in [0, 64, 255, 385, 511] {
            assert!(matches!(
                AcmeJwsSignature::from_rs256(&[1; MAX_RSA_SIGNATURE_BYTES][..length]),
                Err(JoseError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn external_account_binding_uses_non_exporting_hs256_provider() {
        let jwk = crate::test_rsa_jwk(1);
        let url = AcmeUrl::parse("https://ca.example/new-account", false).unwrap();
        let mut output = [0u8; 4096];
        let eab = write_external_account_binding(
            "owner-key-7",
            &url,
            &jwk,
            3,
            &mut Eab([0x0b; 32]),
            &mut output,
        )
        .unwrap();
        let text = core::str::from_utf8(eab).unwrap();
        assert!(text.starts_with("{\"protected\":"));
        assert_eq!(text.matches("signature").count(), 1);
    }
}
