//! Canonical v1 statement supplied to a future owner-admitted update verifier.
use mrml_crypto::{Sha3_512, Sha512};
use crate::parse_system_release;

pub const ONLINE_STATEMENT_PREFIX: &[u8] = b"MRML-ONLINE-RELEASE-VALIDITY\0\x01\x00";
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
    records: &'a [u8],
    issued: u64,
    expires: u64,
}

impl<'a> UnverifiedUpdateStatement<'a> {
    pub fn interval(&self) -> (u64, u64) { (self.issued, self.expires) }

    pub fn verifies_signature(&self, key: &[u8; 32], signature: &[u8; 64]) -> bool {
        mrml_crypto::ed25519_verify(key, self.signed_bytes, signature)
    }

    pub fn signed_bytes(&self) -> &'a [u8] {
        self.signed_bytes
    }

    /// Match an independently selected local descriptor to one canonical record.
    /// This comparison does not authenticate the statement or artifact bytes.
    pub fn matches_artifact_descriptor(
        &self, package: &[u8], version: u64, length: u64, sha512: &[u8; 64], sha3: &[u8; 64],
    ) -> bool {
        let mut rest = self.records;
        while !rest.is_empty() {
            let Ok(record) = ArtifactRecord::read(&mut rest) else {
                return false;
            };
            if record.id == package && record.version == version {
                return record.length == length && &record.sha512[1..] == sha512
                    && &record.sha3[1..] == sha3;
            }
        }
        false
    }

    /// Compare the complete shipped bytes with the length and both digests
    /// in an exact package/version record. This does not authenticate the statement.
    pub fn matches_artifact(&self, package: &[u8], version: u64, shipped: &[u8]) -> bool {
        self.matches_artifact_descriptor(
            package, version, shipped.len() as u64, &Sha512::digest(shipped), &Sha3_512::digest(shipped),
        )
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
            .strip_prefix(ONLINE_STATEMENT_PREFIX)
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
        let records = rest;
        // The release decoder enforces canonical package IDs, strict order and uniqueness.
        for package in generation.packages() {
            let record = ArtifactRecord::read(&mut rest)?;
            if record.id != package.package_id().as_bytes()
                || record.generation != release_generation
                || record.version != package.version()
                || record.sha512[0] != 1
                || record.sha3[0] != 2
                || &record.sha3[1..] != package.artifact_digest()
            {
                return Err(StatementError::Artifacts);
            }
        }
        if !rest.is_empty() {
            return Err(StatementError::Format);
        }
        Ok(Self {
            signed_bytes: statement, records, issued, expires,
        })
    }
}

struct ArtifactRecord<'a> {
    id: &'a [u8],
    generation: u64,
    version: u64,
    length: u64,
    sha512: &'a [u8],
    sha3: &'a [u8],
}

impl<'a> ArtifactRecord<'a> {
    fn read(rest: &mut &'a [u8]) -> Result<Self, StatementError> {
        let id_len = take(rest, 1)?[0] as usize;
        Ok(Self {
            id: take(rest, id_len)?,
            generation: number(rest)?,
            version: number(rest)?,
            length: number(rest)?,
            sha512: take(rest, 65)?,
            sha3: take(rest, 65)?,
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
