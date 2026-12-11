use crate::{AcmeIdentifier, DnsIdentifier, MAX_RSA_SIGNATURE_BYTES, RsaJwk};
use mrml_crypto::{Sha256, rsa_pkcs1_sha256_verify_digest};

pub const MAX_CSR_BYTES: usize = 4096;
pub const MAX_CSR_IDENTIFIERS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CsrError {
    NoIdentifiers,
    TooManyIdentifiers,
    DuplicateOrUnsortedIdentifier,
    WildcardPolicyRequired,
    DerTooLarge,
    SigningUnavailable,
    InvalidSignature,
}

pub struct ApprovedCsrDigest {
    digest: [u8; 32],
    pub key_generation: u64,
    pub policy_generation: u64,
    pub identifier_set_digest: [u8; 32],
}

impl ApprovedCsrDigest {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

pub trait RsaPkcs10Signer {
    fn sign_rsa_pkcs10(
        &mut self,
        approved: &ApprovedCsrDigest,
        signature: &mut [u8],
    ) -> Result<(), CsrError>;
}

fn length_bytes(length: usize, out: &mut [u8; 3]) -> Result<usize, CsrError> {
    if length < 128 {
        out[0] = length as u8;
        Ok(1)
    } else if length <= u8::MAX as usize {
        out[..2].copy_from_slice(&[0x81, length as u8]);
        Ok(2)
    } else if length <= u16::MAX as usize {
        out[0] = 0x82;
        out[1..].copy_from_slice(&(length as u16).to_be_bytes());
        Ok(3)
    } else {
        Err(CsrError::DerTooLarge)
    }
}

fn tlv(tag: u8, content: &[u8], output: &mut [u8]) -> Result<usize, CsrError> {
    let mut encoded_length = [0u8; 3];
    let length_len = length_bytes(content.len(), &mut encoded_length)?;
    let total = 1usize
        .checked_add(length_len)
        .and_then(|value| value.checked_add(content.len()))
        .ok_or(CsrError::DerTooLarge)?;
    if output.len() < total {
        return Err(CsrError::DerTooLarge);
    }
    output[0] = tag;
    output[1..1 + length_len].copy_from_slice(&encoded_length[..length_len]);
    output[1 + length_len..total].copy_from_slice(content);
    Ok(total)
}

struct Bytes<'a> {
    output: &'a mut [u8],
    length: usize,
}

impl<'a> Bytes<'a> {
    fn new(output: &'a mut [u8]) -> Self {
        Self { output, length: 0 }
    }
    fn push(&mut self, bytes: &[u8]) -> Result<(), CsrError> {
        let end = self
            .length
            .checked_add(bytes.len())
            .ok_or(CsrError::DerTooLarge)?;
        self.output
            .get_mut(self.length..end)
            .ok_or(CsrError::DerTooLarge)?
            .copy_from_slice(bytes);
        self.length = end;
        Ok(())
    }
    fn push_tlv(&mut self, tag: u8, content: &[u8]) -> Result<(), CsrError> {
        let written = tlv(tag, content, &mut self.output[self.length..])?;
        self.length += written;
        Ok(())
    }
    fn as_slice(&self) -> &[u8] {
        &self.output[..self.length]
    }
}

const OID_EXTENSION_REQUEST: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
pub(crate) const RSA_SHA256_ALGORITHM: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
const RSA_PUBLIC_KEY_ALGORITHM: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];
pub(crate) const MAX_RSA_SPKI: usize = MAX_RSA_SIGNATURE_BYTES + 40;

pub(crate) fn write_rsa_spki(key: &RsaJwk, output: &mut [u8]) -> Result<usize, CsrError> {
    let mut modulus = [0; MAX_RSA_SIGNATURE_BYTES + 1];
    modulus[1..1 + key.modulus().len()].copy_from_slice(key.modulus());
    let (exponent, start) = key.exponent();
    let mut positive_exponent = [0; 5];
    positive_exponent[1..].copy_from_slice(&exponent);
    let first = start + usize::from(exponent[start] & 0x80 == 0);
    let mut key_content = [0; MAX_RSA_SIGNATURE_BYTES + 16];
    let mut public_key = Bytes::new(&mut key_content);
    public_key.push_tlv(0x02, &modulus[..1 + key.modulus().len()])?;
    public_key.push_tlv(0x02, &positive_exponent[first..])?;
    let mut bits = [0; MAX_RSA_SIGNATURE_BYTES + 21];
    let key_len = tlv(0x30, public_key.as_slice(), &mut bits[1..])?;
    let mut content = [0; MAX_RSA_SPKI];
    let mut spki = Bytes::new(&mut content);
    spki.push(RSA_PUBLIC_KEY_ALGORITHM)?;
    spki.push_tlv(0x03, &bits[..1 + key_len])?;
    tlv(0x30, spki.as_slice(), output)
}

trait CsrIdentifierValue {
    fn compare(&self, other: &Self) -> core::cmp::Ordering;
    fn is_wildcard(&self) -> bool;
    fn update_digest(&self, digest: &mut Sha256);
    fn push_general_name(&self, names: &mut Bytes<'_>) -> Result<(), CsrError>;
}

impl CsrIdentifierValue for DnsIdentifier {
    fn compare(&self, other: &Self) -> core::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
    fn is_wildcard(&self) -> bool {
        self.is_wildcard()
    }
    fn update_digest(&self, digest: &mut Sha256) {
        digest.update(&(self.as_str().len() as u16).to_be_bytes());
        digest.update(self.as_str().as_bytes());
    }
    fn push_general_name(&self, names: &mut Bytes<'_>) -> Result<(), CsrError> {
        names.push_tlv(0x82, self.as_str().as_bytes())
    }
}

impl CsrIdentifierValue for AcmeIdentifier {
    fn compare(&self, other: &Self) -> core::cmp::Ordering {
        self.cmp(other)
    }
    fn is_wildcard(&self) -> bool {
        self.is_wildcard()
    }
    fn update_digest(&self, digest: &mut Sha256) {
        digest.update(self.kind().as_bytes());
        match self {
            Self::Dns(identifier) => {
                digest.update(&(identifier.as_str().len() as u16).to_be_bytes());
                digest.update(identifier.as_str().as_bytes());
            }
            Self::Ip(identifier) => {
                digest.update(&(identifier.octets().len() as u16).to_be_bytes());
                digest.update(identifier.octets());
            }
        }
    }
    fn push_general_name(&self, names: &mut Bytes<'_>) -> Result<(), CsrError> {
        match self {
            Self::Dns(identifier) => names.push_tlv(0x82, identifier.as_str().as_bytes()),
            Self::Ip(identifier) => names.push_tlv(0x87, identifier.octets()),
        }
    }
}

fn identifier_digest<I: CsrIdentifierValue>(identifiers: &[I]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"mrml-acme-csr-identifiers-v1\0");
    for identifier in identifiers {
        identifier.update_digest(&mut digest);
    }
    digest.finalize()
}

fn certification_request_info<I: CsrIdentifierValue>(
    spki: &[u8],
    identifiers: &[I],
    wildcard_authorized: bool,
    output: &mut [u8],
) -> Result<usize, CsrError> {
    if identifiers.is_empty() {
        return Err(CsrError::NoIdentifiers);
    }
    if identifiers.len() > MAX_CSR_IDENTIFIERS {
        return Err(CsrError::TooManyIdentifiers);
    }
    for pair in identifiers.windows(2) {
        if pair[0].compare(&pair[1]) != core::cmp::Ordering::Less {
            return Err(CsrError::DuplicateOrUnsortedIdentifier);
        }
    }
    if !wildcard_authorized && identifiers.iter().any(CsrIdentifierValue::is_wildcard) {
        return Err(CsrError::WildcardPolicyRequired);
    }

    let mut names_content = [0u8; 2048];
    let mut names = Bytes::new(&mut names_content);
    for identifier in identifiers {
        identifier.push_general_name(&mut names)?;
    }
    let mut general_names = [0u8; 2100];
    let general_names_len = tlv(0x30, names.as_slice(), &mut general_names)?;
    let mut extension_content = [0u8; 2200];
    let mut extension = Bytes::new(&mut extension_content);
    extension.push(OID_SUBJECT_ALT_NAME)?;
    extension.push_tlv(0x04, &general_names[..general_names_len])?;
    let mut extension_sequence = [0u8; 2250];
    let extension_len = tlv(0x30, extension.as_slice(), &mut extension_sequence)?;
    let mut extensions = [0u8; 2300];
    let extensions_len = tlv(0x30, &extension_sequence[..extension_len], &mut extensions)?;
    let mut values = [0u8; 2350];
    let values_len = tlv(0x31, &extensions[..extensions_len], &mut values)?;
    let mut attribute_content = [0u8; 2400];
    let mut attribute = Bytes::new(&mut attribute_content);
    attribute.push(OID_EXTENSION_REQUEST)?;
    attribute.push(&values[..values_len])?;
    let mut attribute_sequence = [0u8; 2450];
    let attribute_len = tlv(0x30, attribute.as_slice(), &mut attribute_sequence)?;
    let mut attributes = [0u8; 2500];
    let attributes_len = tlv(0xa0, &attribute_sequence[..attribute_len], &mut attributes)?;

    let mut cri_content = [0u8; MAX_CSR_BYTES];
    let mut cri = Bytes::new(&mut cri_content);
    cri.push(&[0x02, 0x01, 0x00])?;
    cri.push(&[0x30, 0x00])?;
    cri.push(spki)?;
    cri.push(&attributes[..attributes_len])?;
    tlv(0x30, cri.as_slice(), output)
}

pub fn write_rsa_pkcs10_csr<'a>(
    key: &RsaJwk,
    identifiers: &[DnsIdentifier],
    wildcard_authorized: bool,
    key_generation: u64,
    policy_generation: u64,
    signer: &mut impl RsaPkcs10Signer,
    output: &'a mut [u8],
) -> Result<&'a [u8], CsrError> {
    write_rsa_pkcs10_csr_inner(
        key,
        identifiers,
        wildcard_authorized,
        key_generation,
        policy_generation,
        signer,
        output,
    )
}

pub fn write_rsa_pkcs10_csr_identifiers<'a>(
    key: &RsaJwk,
    identifiers: &[AcmeIdentifier],
    wildcard_authorized: bool,
    key_generation: u64,
    policy_generation: u64,
    signer: &mut impl RsaPkcs10Signer,
    output: &'a mut [u8],
) -> Result<&'a [u8], CsrError> {
    write_rsa_pkcs10_csr_inner(
        key,
        identifiers,
        wildcard_authorized,
        key_generation,
        policy_generation,
        signer,
        output,
    )
}

fn write_rsa_pkcs10_csr_inner<'a, I: CsrIdentifierValue>(
    key: &RsaJwk,
    identifiers: &[I],
    wildcard_authorized: bool,
    key_generation: u64,
    policy_generation: u64,
    signer: &mut impl RsaPkcs10Signer,
    output: &'a mut [u8],
) -> Result<&'a [u8], CsrError> {
    let mut spki = [0; MAX_RSA_SPKI];
    let spki_len = write_rsa_spki(key, &mut spki)?;
    write_signed_csr(
        &spki[..spki_len],
        RSA_SHA256_ALGORITHM,
        identifiers,
        wildcard_authorized,
        key_generation,
        policy_generation,
        |approved, output| {
            let signature = &mut output[..key.modulus().len()];
            signer.sign_rsa_pkcs10(approved, signature)?;
            let (exponent, start) = key.exponent();
            rsa_pkcs1_sha256_verify_digest(
                key.modulus(),
                &exponent[start..],
                approved.digest(),
                signature,
            )
            .map_err(|_| CsrError::InvalidSignature)?;
            Ok(signature.len())
        },
        output,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_signed_csr<'a, I: CsrIdentifierValue>(
    spki: &[u8],
    signature_algorithm: &[u8],
    identifiers: &[I],
    wildcard_authorized: bool,
    key_generation: u64,
    policy_generation: u64,
    sign: impl FnOnce(&ApprovedCsrDigest, &mut [u8]) -> Result<usize, CsrError>,
    output: &'a mut [u8],
) -> Result<&'a [u8], CsrError> {
    let mut cri = [0u8; MAX_CSR_BYTES];
    let cri_len = certification_request_info(spki, identifiers, wildcard_authorized, &mut cri)?;
    let approved = ApprovedCsrDigest {
        digest: Sha256::digest(&cri[..cri_len]),
        key_generation,
        policy_generation,
        identifier_set_digest: identifier_digest(identifiers),
    };
    let mut signature_bits = [0; MAX_RSA_SIGNATURE_BYTES + 1];
    let signature_len = sign(&approved, &mut signature_bits[1..])?;
    let mut content = [0u8; MAX_CSR_BYTES];
    let mut csr = Bytes::new(&mut content);
    csr.push(&cri[..cri_len])?;
    csr.push(signature_algorithm)?;
    csr.push_tlv(0x03, &signature_bits[..1 + signature_len])?;
    let total = tlv(0x30, csr.as_slice(), output)?;
    Ok(&output[..total])
}

#[cfg(test)]
mod tests {
    use super::*;
    // Exercise DER policy independently of the RSA provider's signature.
    fn test_csr<'a, I: CsrIdentifierValue>(
        identifiers: &[I],
        wildcard_authorized: bool,
        key_generation: u64,
        policy_generation: u64,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], CsrError> {
        let mut spki = [0; MAX_RSA_SPKI];
        let len = write_rsa_spki(&crate::test_rsa_jwk(1), &mut spki)?;
        write_signed_csr(
            &spki[..len],
            RSA_SHA256_ALGORITHM,
            identifiers,
            wildcard_authorized,
            key_generation,
            policy_generation,
            |approved, signature| {
                assert_ne!(approved.digest(), &[0; 32]);
                signature[..384].fill(1);
                Ok(384)
            },
            output,
        )
    }

    #[test]
    fn emits_bounded_csr_with_exact_san_names() {
        let names = [
            DnsIdentifier::parse("git.mrml.ca", false).unwrap(),
            DnsIdentifier::parse("raw.mrml.ca", false).unwrap(),
        ];
        let mut output = [0u8; MAX_CSR_BYTES];
        let csr =
            test_csr(&names, false, 4, 9, &mut output).unwrap();
        assert_eq!(csr[0], 0x30);
        assert!(
            csr.windows(b"git.mrml.ca".len())
                .any(|window| window == b"git.mrml.ca")
        );
        assert!(
            csr.windows(b"raw.mrml.ca".len())
                .any(|window| window == b"raw.mrml.ca")
        );
    }

    #[test]
    fn rejects_duplicates_unsorted_names_and_unapproved_wildcards() {
        let a = DnsIdentifier::parse("a.example", false).unwrap();
        let b = DnsIdentifier::parse("b.example", false).unwrap();
        let wildcard = DnsIdentifier::parse("*.example", true).unwrap();
        let mut output = [0u8; MAX_CSR_BYTES];
        assert!(matches!(
            test_csr(&[b, a], false, 1, 1, &mut output),
            Err(CsrError::DuplicateOrUnsortedIdentifier)
        ));
        assert!(matches!(
            test_csr(&[a, a], false, 1, 1, &mut output),
            Err(CsrError::DuplicateOrUnsortedIdentifier)
        ));
        assert!(matches!(
            test_csr(&[wildcard],
                false,
                1,
                1, &mut output
            ),
            Err(CsrError::WildcardPolicyRequired)
        ));
    }

    #[test]
    fn emits_ip_subject_alt_names_as_raw_address_octets() {
        let identifiers = [
            AcmeIdentifier::Dns(DnsIdentifier::parse("git.example", false).unwrap()),
            AcmeIdentifier::Ip(crate::IpIdentifier::parse("192.0.2.1").unwrap()),
            AcmeIdentifier::Ip(crate::IpIdentifier::parse("2001:db8::1").unwrap()),
        ];
        let mut output = [0u8; MAX_CSR_BYTES];
        let csr = test_csr(&identifiers,
            false,
            5,
            9, &mut output,
        )
        .unwrap();
        assert!(csr.windows(6).any(|value| value == [0x87, 4, 192, 0, 2, 1]));
        let ipv6 = crate::IpIdentifier::parse("2001:db8::1").unwrap();
        assert!(
            csr.windows(18).any(|value| {
                value[0] == 0x87 && value[1] == 16 && &value[2..] == ipv6.octets()
            })
        );
        assert!(!csr.windows(9).any(|value| value == b"192.0.2.1"));
    }
}
