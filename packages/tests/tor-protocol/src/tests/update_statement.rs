//! Canonical v1 statement supplied to a future owner-admitted update verifier.
use mrml_crypto::Sha3_512;
use mrml_package_format::parse_system_release;

const PREFIX: &[u8] = b"MRML-ONLINE-RELEASE-VALIDITY\0\x01\x00";
const MAX_STATEMENT: usize = 105114;

#[derive(Debug, PartialEq, Eq)]
pub enum StatementError {
    Format,
    Channel,
    Release,
    Validity,
    Artifacts,
}

/// Structural evidence only. There is no conversion to an accepted release.
#[derive(Debug)]
pub struct UnverifiedUpdateStatement<'a> {
    signed_bytes: &'a [u8],
}

impl<'a> UnverifiedUpdateStatement<'a> {
    pub fn signed_bytes(&self) -> &'a [u8] {
        self.signed_bytes
    }

    /// The channel and offline release key ID come from outside the response.
    pub fn parse(
        statement: &'a [u8],
        selected_channel: &[u8],
        release_bytes: &[u8],
        selected_release_key: &[u8; 64],
    ) -> Result<Self, StatementError> {
        if statement.len() > MAX_STATEMENT {
            return Err(StatementError::Format);
        }
        let mut rest = statement
            .strip_prefix(PREFIX)
            .ok_or(StatementError::Format)?;
        let channel_len = take(&mut rest, 1)?[0] as usize;
        let channel = take(&mut rest, channel_len)?;
        if !(1..=32).contains(&channel_len)
            || channel != selected_channel
            || !channel
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return Err(StatementError::Channel);
        }
        let release_generation = number(&mut rest)?;
        let release_hash = take(&mut rest, 64)?;
        let issued = number(&mut rest)?;
        let expires = number(&mut rest)?;
        if issued >= expires {
            return Err(StatementError::Validity);
        }
        let count = u16::from_le_bytes(take(&mut rest, 2)?.try_into().unwrap());
        let release = parse_system_release(release_bytes).map_err(|_| StatementError::Release)?;
        let generation = release.generation();
        if release.key_id() != *selected_release_key
            || generation.generation() != release_generation
            || release_hash != Sha3_512::digest(release_bytes)
        {
            return Err(StatementError::Release);
        }
        if u32::from(count) != generation.package_count() {
            return Err(StatementError::Artifacts);
        }
        // The release decoder enforces canonical package IDs, strict order and uniqueness.
        for package in generation.packages() {
            let id_len = take(&mut rest, 1)?[0] as usize;
            let id = take(&mut rest, id_len)?;
            let record_generation = number(&mut rest)?;
            let version = number(&mut rest)?;
            let _size = number(&mut rest)?;
            let sha512 = take(&mut rest, 65)?;
            let sha3 = take(&mut rest, 65)?;
            if id != package.package_id().as_bytes()
                || record_generation != release_generation
                || version != package.version()
                || sha512[0] != 1
                || sha3[0] != 2
                || &sha3[1..] != package.artifact_digest()
            {
                return Err(StatementError::Artifacts);
            }
        }
        if !rest.is_empty() {
            return Err(StatementError::Format);
        }
        Ok(Self {
            signed_bytes: statement,
        })
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], StatementError> {
    let (field, next) = rest.split_at_checked(n).ok_or(StatementError::Format)?;
    *rest = next;
    Ok(field)
}

fn number(rest: &mut &[u8]) -> Result<u64, StatementError> {
    Ok(u64::from_le_bytes(take(rest, 8)?.try_into().unwrap()))
}

#[cfg(test)]
struct FixturePermission<'a> {
    purpose_version: &'a [u8],
    channel: &'a [u8],
    public_key: [u8; 32],
}

#[cfg(test)]
impl FixturePermission<'_> {
    fn verifies(&self, statement: &UnverifiedUpdateStatement<'_>, signature: &[u8; 64]) -> bool {
        let bytes = statement.signed_bytes();
        // The typed reader already checked the prefix and channel bounds.
        let channel_size = usize::from(bytes[PREFIX.len()]);
        let channel_start = PREFIX.len() + 1;
        self.purpose_version == PREFIX
            && self.channel == &bytes[channel_start..channel_start + channel_size]
            && mrml_crypto::ed25519_verify(&self.public_key, bytes, signature)
    }
}

const PACKAGE: &str = "org.mrml.zstd";
const CHANNEL: &[u8] = b"stable";
const FIXTURE_SEED: [u8; 32] = [0x42; 32];

fn release() -> &'static (Vec<u8>, [u8; 64]) {
    use mrml_crypto::{LAMPORT_PRIVATE_KEY_BYTES, LAMPORT_PUBLIC_KEY_BYTES, lamport_public_key};
    use mrml_package_format::{
        ComponentInterfaceProvider, ComponentInterfaceRequirement, ComponentProviderForms,
        SystemGenerationDigestRecord, encode_interface_catalog, encode_system_generation,
        encode_system_release,
    };
    static LOCAL: std::sync::OnceLock<(Vec<u8>, [u8; 64])> = std::sync::OnceLock::new();
    LOCAL.get_or_init(|| {
        let digest = Sha3_512::digest(super::PAYLOAD);
        let mut generation = [0; 256];
        let n = encode_system_generation(
            5,
            &[SystemGenerationDigestRecord {
                package_id: PACKAGE,
                version: 3,
                artifact_digest: &digest,
            }],
            &mut generation,
        )
        .unwrap();
        let interface = "org.mrml.interface.compression.zstd";
        let requirement =
            ComponentInterfaceRequirement::exact(PACKAGE, interface, 3, [0x6a; 32]).unwrap();
        let provider = ComponentInterfaceProvider::exact(
            PACKAGE,
            interface,
            3,
            [0x6a; 32],
            ComponentProviderForms::MICROVM,
        )
        .unwrap();
        let mut catalog = [0; 256];
        let m = encode_interface_catalog(5, &[requirement], &[provider], &mut catalog).unwrap();
        // Single public development key, used for this one immutable release.
        let seed = vec![0x5a; LAMPORT_PRIVATE_KEY_BYTES];
        let private: &[u8; LAMPORT_PRIVATE_KEY_BYTES] = seed.as_slice().try_into().unwrap();
        let mut public = vec![0; LAMPORT_PUBLIC_KEY_BYTES];
        lamport_public_key(private, &mut public).unwrap();
        let mut encoded = vec![0; 128 * 1024];
        let size =
            encode_system_release(&generation[..n], &catalog[..m], private, &mut encoded).unwrap();
        encoded.truncate(size);
        (encoded, Sha3_512::digest(&public))
    })
}

// Detached signature followed by statement bytes is local test framing.
pub(super) fn signed_body() -> Vec<u8> {
    let mut statement = PREFIX.to_vec();
    statement.push(CHANNEL.len() as u8);
    statement.extend(CHANNEL);
    statement.extend(5u64.to_le_bytes());
    statement.extend(Sha3_512::digest(&release().0));
    statement.extend(1830297500u64.to_le_bytes());
    statement.extend(1830297700u64.to_le_bytes());
    statement.extend(1u16.to_le_bytes());
    statement.push(PACKAGE.len() as u8);
    statement.extend(PACKAGE.as_bytes());
    for n in [5u64, 3, super::PAYLOAD.len() as u64] {
        statement.extend(n.to_le_bytes());
    }
    statement.push(1);
    statement.extend(mrml_crypto::Sha512::digest(super::PAYLOAD));
    statement.push(2);
    statement.extend(Sha3_512::digest(super::PAYLOAD));
    let mut body = mrml_crypto::ed25519_sign(&FIXTURE_SEED, &statement).to_vec();
    body.extend(statement);
    body
}

fn authenticated_record(body: &[u8]) -> Option<&[u8]> {
    let (sig, statement) = body.split_first_chunk::<64>()?;
    let (release, key) = release();
    let parsed = UnverifiedUpdateStatement::parse(statement, CHANNEL, release, key).ok()?;
    let permission = FixturePermission {
        purpose_version: PREFIX,
        channel: CHANNEL,
        public_key: mrml_crypto::ed25519_public(&FIXTURE_SEED),
    };
    if !permission.verifies(&parsed, sig) {
        return None;
    }
    // The canonical reader above checked the pinned one-artifact release and EOF.
    let size = 1 + PACKAGE.len() + 154;
    statement.get(statement.len().checked_sub(size)?..)
}

pub(in crate::tests::session_join) struct PayloadRecord(Vec<u8>);
impl PayloadRecord {
    pub(super) fn matches(&self, bytes: &[u8]) -> bool {
        let parsed = mrml_package_format::parse_system_release(&release().0).unwrap();
        let digest = parsed
            .generation()
            .packages()
            .next()
            .unwrap()
            .artifact_digest();
        super::artifact_record::artifact_bytes_match(&self.0, 5, PACKAGE, 3, digest, bytes)
    }
}

pub(super) fn check(body: &[u8]) -> PayloadRecord {
    let record = authenticated_record(body).expect("fixture signature and release association");
    for tail in [66, 1] {
        let mut changed = body.to_vec();
        changed[body.len() - tail] ^= 1;
        assert!(authenticated_record(&changed).is_none());
    }
    PayloadRecord(record.to_vec())
}
