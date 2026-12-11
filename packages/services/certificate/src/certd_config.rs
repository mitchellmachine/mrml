use crate::{CertdPeerIdentity, certd_identifier_set_digest};
use mrml_acme::{AcmeUrl, CertificateProfile, DnsIdentifier, MAX_CSR_IDENTIFIERS};
use mrml_json::Value;

pub const MAX_CERTD_CONFIG_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertdDirectoryClass {
    LocalTest,
    PublicStaging,
    PublicProduction,
}

#[derive(Clone, Copy)]
pub struct CertdConfig {
    pub directory_url: AcmeUrl,
    pub directory_generation: u64,
    pub directory_class: CertdDirectoryClass,
    pub account_identity: [u8; 16],
    pub account_generation: u64,
    pub identity: [u8; 16],
    pub key_generation: u64,
    rsa_signing_provider: CertdPeerIdentity,
    pub policy_generation: u64,
    pub identifiers: [Option<DnsIdentifier>; MAX_CSR_IDENTIFIERS],
    pub identifier_count: u8,
    pub identifier_set_digest: [u8; 32],
    pub wildcard_enabled: bool,
    pub trust_store_sha256: [u8; 32],
    pub maximum_validity_seconds: u64,
    pub minimum_remaining_lifetime_seconds: u64,
    pub maximum_chain_length: u8,
    pub certificate_profile: CertificateProfile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertdConfigError {
    Oversized,
    Malformed,
    UnknownField,
    MissingField,
    InvalidDirectory,
    ProductionNotEnabled,
    InvalidIdentity,
    InvalidGeneration,
    LegacyKeyRequiresMigration,
    UnsupportedKeyAlgorithm,
    InvalidSigningProvider,
    InvalidIdentifiers,
    WildcardNotEnabled,
}

impl CertdConfig {
    pub fn rsa_signing_provider(&self) -> CertdPeerIdentity {
        self.rsa_signing_provider
    }
}

pub fn parse_certd_config(source: &str) -> Result<CertdConfig, CertdConfigError> {
    if source.is_empty() || source.len() > MAX_CERTD_CONFIG_BYTES {
        return Err(CertdConfigError::Oversized);
    }
    let value = mrml_json::parse(source).map_err(|_| CertdConfigError::Malformed)?;
    let object = value.as_object().ok_or(CertdConfigError::Malformed)?;
    const FIELDS: [&str; 17] = [
        "directory_url",
        "directory_generation",
        "directory_class",
        "production_enabled",
        "account_identity",
        "account_generation",
        "identity",
        "key_generation",
        "policy_generation",
        "identifiers",
        "wildcard_enabled",
        "key_algorithm",
        "trust_store_sha256",
        "maximum_validity_seconds",
        "minimum_remaining_lifetime_seconds",
        "maximum_chain_length",
        "certificate_profile",
    ];
    if object
        .iter()
        .any(|(key, _)| !FIELDS.contains(&key.as_str()) && key.as_str() != "rsa_signing_provider")
    {
        return Err(CertdConfigError::UnknownField);
    }
    if FIELDS.iter().any(|field| value.get(field).is_none()) {
        return Err(CertdConfigError::MissingField);
    }
    match text(&value, "key_algorithm")? {
        "P-256" => return Err(CertdConfigError::LegacyKeyRequiresMigration),
        "RSA-3072" => {}
        _ => return Err(CertdConfigError::UnsupportedKeyAlgorithm),
    }
    let provider = value
        .get("rsa_signing_provider")
        .filter(|provider| provider.as_object().is_some_and(|fields| fields.len() == 2))
        .ok_or(CertdConfigError::InvalidSigningProvider)?;
    let provider_id = |key| {
        provider
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value != 0)
            .ok_or(CertdConfigError::InvalidSigningProvider)
    };
    let rsa_signing_provider = CertdPeerIdentity {
        uid: provider_id("uid")?,
        gid: provider_id("gid")?,
    };
    let directory_class = match text(&value, "directory_class")? {
        "local-test" => CertdDirectoryClass::LocalTest,
        "public-staging" => CertdDirectoryClass::PublicStaging,
        "public-production" => CertdDirectoryClass::PublicProduction,
        _ => return Err(CertdConfigError::InvalidDirectory),
    };
    let production_enabled = value
        .get("production_enabled")
        .and_then(Value::as_bool)
        .ok_or(CertdConfigError::MissingField)?;
    if (directory_class == CertdDirectoryClass::PublicProduction) != production_enabled {
        return Err(CertdConfigError::ProductionNotEnabled);
    }
    let directory_url = AcmeUrl::parse(
        text(&value, "directory_url")?,
        directory_class == CertdDirectoryClass::LocalTest,
    )
    .map_err(|_| CertdConfigError::InvalidDirectory)?;
    let directory_generation = generation(&value, "directory_generation")?;
    let account_generation = generation(&value, "account_generation")?;
    let key_generation = generation(&value, "key_generation")?;
    let policy_generation = generation(&value, "policy_generation")?;
    let account_identity = identity(&value, "account_identity")?;
    let identity = identity(&value, "identity")?;
    if account_identity == identity {
        return Err(CertdConfigError::InvalidIdentity);
    }
    let wildcard_enabled = value
        .get("wildcard_enabled")
        .and_then(Value::as_bool)
        .ok_or(CertdConfigError::MissingField)?;
    let list = value
        .get("identifiers")
        .and_then(Value::as_array)
        .ok_or(CertdConfigError::MissingField)?;
    if list.is_empty() || list.len() > MAX_CSR_IDENTIFIERS {
        return Err(CertdConfigError::InvalidIdentifiers);
    }
    let mut identifiers = [None; MAX_CSR_IDENTIFIERS];
    let mut previous: Option<DnsIdentifier> = None;
    for (index, item) in list.iter().enumerate() {
        let text = item.as_str().ok_or(CertdConfigError::InvalidIdentifiers)?;
        let identifier = DnsIdentifier::parse(text, wildcard_enabled)
            .map_err(|_| CertdConfigError::InvalidIdentifiers)?;
        if identifier.is_wildcard() && !wildcard_enabled {
            return Err(CertdConfigError::WildcardNotEnabled);
        }
        if previous.is_some_and(|prior| prior.as_str() >= identifier.as_str()) {
            return Err(CertdConfigError::InvalidIdentifiers);
        }
        identifiers[index] = Some(identifier);
        previous = Some(identifier);
    }
    let identifier_set_digest = certd_identifier_set_digest(&identifiers[..list.len()]);
    let trust_store_sha256 = digest(text(&value, "trust_store_sha256")?)?;
    let maximum_validity_seconds = generation(&value, "maximum_validity_seconds")?;
    let minimum_remaining_lifetime_seconds =
        generation(&value, "minimum_remaining_lifetime_seconds")?;
    let maximum_chain_length = u8::try_from(generation(&value, "maximum_chain_length")?)
        .map_err(|_| CertdConfigError::InvalidGeneration)?;
    let certificate_profile =
        CertificateProfile::parse(text(&value, "certificate_profile")?, directory_generation)
            .map_err(|_| CertdConfigError::InvalidGeneration)?;
    if !(86_400..=34_560_000).contains(&maximum_validity_seconds)
        || minimum_remaining_lifetime_seconds < 3_600
        || minimum_remaining_lifetime_seconds >= maximum_validity_seconds
        || !(1..=8).contains(&maximum_chain_length)
    {
        return Err(CertdConfigError::InvalidGeneration);
    }
    Ok(CertdConfig {
        directory_url,
        directory_generation,
        directory_class,
        account_identity,
        account_generation,
        identity,
        key_generation,
        rsa_signing_provider,
        policy_generation,
        identifiers,
        identifier_count: list.len() as u8,
        identifier_set_digest,
        wildcard_enabled,
        trust_store_sha256,
        maximum_validity_seconds,
        minimum_remaining_lifetime_seconds,
        maximum_chain_length,
        certificate_profile,
    })
}

fn digest(value: &str) -> Result<[u8; 32], CertdConfigError> {
    let input = value.as_bytes();
    if input.len() != 64
        || input
            .iter()
            .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err(CertdConfigError::InvalidGeneration);
    }
    let mut output = [0u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = nibble(input[index * 2])
            .and_then(|high| nibble(input[index * 2 + 1]).map(|low| high << 4 | low))
            .ok_or(CertdConfigError::InvalidGeneration)?;
    }
    if output == [0; 32] {
        Err(CertdConfigError::InvalidGeneration)
    } else {
        Ok(output)
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, CertdConfigError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or(CertdConfigError::MissingField)
}

fn generation(value: &Value, key: &str) -> Result<u64, CertdConfigError> {
    let generation = value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(CertdConfigError::MissingField)?;
    if generation == 0 {
        Err(CertdConfigError::InvalidGeneration)
    } else {
        Ok(generation)
    }
}

fn identity(value: &Value, key: &str) -> Result<[u8; 16], CertdConfigError> {
    let input = text(value, key)?.as_bytes();
    if input.len() != 32
        || input
            .iter()
            .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err(CertdConfigError::InvalidIdentity);
    }
    let mut output = [0u8; 16];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = nibble(input[index * 2])
            .and_then(|high| nibble(input[index * 2 + 1]).map(|low| high << 4 | low))
            .ok_or(CertdConfigError::InvalidIdentity)?;
    }
    if output == [0; 16] {
        Err(CertdConfigError::InvalidIdentity)
    } else {
        Ok(output)
    }
}

fn nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"{"directory_url":"https://acme-staging-v02.api.letsencrypt.org/directory","directory_generation":1,"directory_class":"public-staging","production_enabled":false,"account_identity":"11111111111111111111111111111111","account_generation":1,"identity":"22222222222222222222222222222222","key_generation":1,"policy_generation":1,"identifiers":["example.com","www.example.com"],"wildcard_enabled":false,"key_algorithm":"RSA-3072","rsa_signing_provider":{"uid":21007,"gid":21008},"trust_store_sha256":"1111111111111111111111111111111111111111111111111111111111111111","maximum_validity_seconds":7776000,"minimum_remaining_lifetime_seconds":604800,"maximum_chain_length":4,"certificate_profile":"classic"}"#;

    #[test]
    fn exact_policy_derives_stable_identifier_binding() {
        let config = parse_certd_config(CONFIG).unwrap();
        assert_eq!(config.identifier_count, 2);
        assert_eq!(config.identifiers[0].unwrap().as_str(), "example.com");
        assert_ne!(config.identifier_set_digest, [0; 32]);
        assert_eq!(config.trust_store_sha256, [0x11; 32]);
        assert_eq!(config.minimum_remaining_lifetime_seconds, 604_800);
        assert_eq!(config.maximum_chain_length, 4);
    }

    #[test]
    fn legacy_key_requires_migration_even_with_an_rsa_provider() {
        let legacy_with_provider = CONFIG.replace("RSA-3072", "P-256");
        let legacy_without_provider =
            legacy_with_provider.replace(r#","rsa_signing_provider":{"uid":21007,"gid":21008}"#, "");
        for source in [&legacy_with_provider, &legacy_without_provider] {
            assert!(matches!(
                parse_certd_config(source),
                Err(CertdConfigError::LegacyKeyRequiresMigration)
            ));
        }
        assert!(matches!(
            parse_certd_config(&CONFIG.replace("RSA-3072", "RSA")),
            Err(CertdConfigError::UnsupportedKeyAlgorithm)
        ));
    }

    #[test]
    fn rsa_configuration_requires_an_exact_nonzero_provider_peer() {
        let peer = parse_certd_config(CONFIG).unwrap().rsa_signing_provider();
        assert_eq!(peer.uid, 21007);
        assert_eq!(peer.gid, 21008);
        let missing = CONFIG.replace(r#","rsa_signing_provider":{"uid":21007,"gid":21008}"#, "");
        assert!(matches!(
            parse_certd_config(&missing),
            Err(CertdConfigError::InvalidSigningProvider)
        ));
        for provider in [r#"{"uid":0,"gid":21008}"#, r#"{"uid":21007,"other":21008}"#] {
            assert!(matches!(
                parse_certd_config(&CONFIG.replace(r#"{"uid":21007,"gid":21008}"#, provider)),
                Err(CertdConfigError::InvalidSigningProvider)
            ));
        }
    }

    #[test]
    fn unknown_fields_unsorted_names_and_implicit_production_fail_closed() {
        assert!(matches!(
            parse_certd_config(&CONFIG.replace(
                r#""wildcard_enabled":false"#,
                r#""wildcard_enabled":false,"extra":true"#
            )),
            Err(CertdConfigError::UnknownField)
        ));
        assert!(matches!(
            parse_certd_config(&CONFIG.replace(
                "example.com\",\"www.example.com",
                "www.example.com\",\"example.com"
            )),
            Err(CertdConfigError::InvalidIdentifiers)
        ));
        let production = CONFIG.replace("public-staging", "public-production");
        assert!(matches!(
            parse_certd_config(&production),
            Err(CertdConfigError::ProductionNotEnabled)
        ));
    }

    #[test]
    fn wildcard_requires_explicit_policy_and_distinct_nonzero_identities() {
        assert!(matches!(
            parse_certd_config(&CONFIG.replace("www.example.com", "*.example.com")),
            Err(CertdConfigError::InvalidIdentifiers)
        ));
        assert!(matches!(
            parse_certd_config(&CONFIG.replace(
                "22222222222222222222222222222222",
                "11111111111111111111111111111111"
            )),
            Err(CertdConfigError::InvalidIdentity)
        ));
    }
}
