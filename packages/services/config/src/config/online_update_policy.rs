use super::*;
use mrml_crypto::Sha3_512;

const PURPOSE: &[u8] = mrml_package_format::ONLINE_STATEMENT_PREFIX;
const CHANNEL: &[u8] = b"stable";

/// Ordered public key identifiers proposed for a single Config policy comparison.
pub struct OnlineUpdateKeyRoles {
    release: [u8; 64],
    statement: [u8; 64],
}

impl OnlineUpdateKeyRoles {
    pub fn new(release: [u8; 64], statement: [u8; 64]) -> Result<Self, ConfigError> {
        if release == statement || release == [0; 64] || statement == [0; 64] {
            return Err(ConfigError::InvalidValue);
        }
        Ok(Self { release, statement })
    }

    /// Value for an owner's ordinary Config transaction. Empty bytes disable the rule.
    pub fn policy_value(&self) -> Result<ConfigValue, ConfigError> {
        let mut digest = Sha3_512::new();
        digest.update(b"MRML Config online update key roles v1\0");
        digest.update(PURPOSE);
        digest.update(CHANNEL);
        digest.update(&self.release);
        digest.update(&self.statement);
        ConfigValue::bytes(&digest.finalize())
    }
}

/// Signature evidence for one stable-channel statement. It carries no activation rights.
pub struct CheckedOnlineStatement {
    root: ObjectId,
    object: ObjectId,
    setting: SettingId,
    revision: u64,
    roles: OnlineUpdateKeyRoles,
    statement_digest: [u8; 64],
    release_digest: [u8; 64],
    interval: (u64, u64),
}

impl CheckedOnlineStatement {
    pub fn statement_digest(&self) -> &[u8; 64] { &self.statement_digest }
    pub fn release_digest(&self) -> &[u8; 64] { &self.release_digest }
    pub fn validity_interval(&self) -> (u64, u64) { self.interval }
    pub fn channel(&self) -> &'static [u8] { CHANNEL }
    pub fn setting_revision(&self) -> u64 { self.revision }
}
impl<const S: usize, const A: usize> ConfigurationService<S, A> {
    /// The Config owner supplies the setting and both key roles. Network inputs
    /// are limited to the candidate release, statement and detached signature.
    pub fn verify_online_statement(
        &self, caps: &impl CapabilityAuthorizer, control: Capability, read: Capability,
        setting: SettingId, revision: u64, roles: OnlineUpdateKeyRoles,
        statement_key: &[u8; 32], release: &[u8], statement: &[u8], signature: &[u8; 64],
    ) -> Result<CheckedOnlineStatement, ConfigError> {
        self.check_online_update_policy(caps, control, read, setting, revision, PURPOSE, CHANNEL, &roles)?;
        if Sha3_512::digest(statement_key) != roles.statement {
            return Err(ConfigError::InvalidValue);
        }
        let parsed = mrml_package_format::UnverifiedUpdateStatement::parse(
            statement, CHANNEL, release, &roles.release,
        ).map_err(|_| ConfigError::InvalidValue)?;
        if !parsed.verifies_signature(statement_key, signature) {
            return Err(ConfigError::InvalidValue);
        }
        Ok(CheckedOnlineStatement {
            root: self.root, object: self.entry(setting)?.schema.object, setting, revision, roles,
            statement_digest: Sha3_512::digest(parsed.signed_bytes()),
            release_digest: Sha3_512::digest(release), interval: parsed.interval(),
        })
    }

    /// Revalidate at use against the owner's current Config instance. This
    /// local read cannot serialize a separate durable Deployment transaction.
    pub fn recheck_statement_policy(
        &self, caps: &impl CapabilityAuthorizer, control: Capability, read: Capability,
        evidence: &CheckedOnlineStatement,
    ) -> Result<(), ConfigError> {
        self.check_online_update_policy(caps, control, read, evidence.setting,
            evidence.revision, PURPOSE, CHANNEL, &evidence.roles)?;
        if self.root != evidence.root || self.entry(evidence.setting)?.schema.object != evidence.object {
            return Err(ConfigError::WrongObject);
        }
        Ok(())
    }
    /// Compare the release named by an online statement with the exact signed
    /// envelope under the current owner selection. The statement digest is an
    /// untrusted claim. Success neither verifies the statement nor commits state.
    pub fn check_online_statement_release(
        &self,
        caps: &impl CapabilityAuthorizer,
        control: Capability,
        read: Capability,
        setting: SettingId,
        revision: u64,
        roles: &OnlineUpdateKeyRoles,
        release_bytes: &[u8],
        claimed_release_digest: &[u8; 64],
    ) -> Result<(), ConfigError> {
        self.check_online_update_policy(caps, control, read, setting, revision, PURPOSE, CHANNEL, roles)?;
        let release = mrml_package_format::parse_system_release(release_bytes)
            .map_err(|_| ConfigError::InvalidValue)?;
        if release.key_id() != roles.release || Sha3_512::digest(release_bytes) != *claimed_release_digest {
            return Err(ConfigError::InvalidValue);
        }
        Ok(())
    }
    /// Owner-side comparison only. CONTROL designates the setting on this service
    /// for this call; READ must independently authorize its exact schema object.
    /// The revision is the selected setting's last committed revision.
    pub fn check_online_update_policy(
        &self,
        caps: &impl CapabilityAuthorizer,
        control: Capability,
        read: Capability,
        setting: SettingId,
        revision: u64,
        purpose: &[u8],
        channel: &[u8],
        roles: &OnlineUpdateKeyRoles,
    ) -> Result<(), ConfigError> {
        Self::authorize(caps, control, Rights::CONTROL, self.root)?;
        let record = self.read(caps, read, setting)?;
        if self.entry(setting)?.schema.constraint != (Constraint::Bytes { maximum_length: 64 }) {
            return Err(ConfigError::InvalidSchema);
        }
        let value = record.value.ok_or(ConfigError::MissingSetting)?;
        if revision == 0 || revision != record.revision {
            return Err(ConfigError::RevisionConflict { current: record.revision });
        }
        if purpose != PURPOSE || channel != CHANNEL || value != roles.policy_value()? {
            return Err(ConfigError::InvalidValue);
        }
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct OfflineStatementIdentity {
    pub(super) statement_digest: [u8; 64],
    pub(super) release_digest: [u8; 64],
    pub(super) config_revision: u64,
}

#[cfg(test)]
pub(super) enum OfflineStatementInput<'a> {
    Absent(SettingId),
    Checked {
        evidence: &'a CheckedOnlineStatement,
        expected: OfflineStatementIdentity,
    },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct OfflineStatementStatus(Option<u64>);

#[cfg(test)]
impl OfflineStatementStatus {
    pub(super) fn policy_revision(self) -> Option<u64> {
        self.0
    }
}

#[cfg(test)]
impl<const S: usize, const A: usize> ConfigurationService<S, A> {
    // The fixture owner supplies the statement or explicit absence.
    // The result carries no statement data or freshness evaluation.
    pub(super) fn observe_offline_statement(
        &self,
        caps: &impl CapabilityAuthorizer,
        control: Capability,
        read: Capability,
        input: OfflineStatementInput<'_>,
    ) -> Result<OfflineStatementStatus, ConfigError> {
        match input {
            OfflineStatementInput::Absent(setting) => {
                Self::authorize(caps, control, Rights::CONTROL, self.root)?;
                self.read(caps, read, setting)?;
                Ok(OfflineStatementStatus(None))
            }
            OfflineStatementInput::Checked { evidence, expected } => {
                self.recheck_statement_policy(caps, control, read, evidence)?;
                if *evidence.statement_digest() != expected.statement_digest
                    || *evidence.release_digest() != expected.release_digest
                    || evidence.setting_revision() != expected.config_revision
                {
                    return Err(ConfigError::InvalidValue);
                }
                Ok(OfflineStatementStatus(Some(evidence.setting_revision())))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_online_policy_requires_exact_owner_read_revision_and_key_roles() {
        let root = ObjectId(700);
        let object = ObjectId(701);
        let setting = SettingId::new(1).unwrap();
        let schema = SettingSchema::bytes(setting, object, 64).unwrap();
        let mut service = ConfigurationService::<1, 8>::new(root, &[schema]).unwrap();
        let mut caps = CapabilitySpace::<5>::new();
        let control = caps.insert(root, Rights::CONTROL).unwrap();
        let write = caps.insert(object, Rights::WRITE).unwrap();
        let read = caps.insert(object, Rights::READ).unwrap();
        let foreign = caps.insert(root, Rights::READ).unwrap();
        let wrong_owner = caps.insert(object, Rights::CONTROL).unwrap();
        let roles = OnlineUpdateKeyRoles::new([1; 64], [2; 64]).unwrap();
        let swapped = OnlineUpdateKeyRoles::new([2; 64], [1; 64]).unwrap();
        assert!(OnlineUpdateKeyRoles::new([1; 64], [1; 64]).is_err());
        assert!(OnlineUpdateKeyRoles::new([0; 64], [1; 64]).is_err());
        let check = |svc: &ConfigurationService<1, 8>, owner, reader, rev, purpose: &[u8], channel: &[u8], keys: &OnlineUpdateKeyRoles| {
            svc.check_online_update_policy(&caps, owner, reader, setting, rev, purpose, channel, keys)
        };
        assert_eq!(check(&service, control, read, 0, PURPOSE, CHANNEL, &roles), Err(ConfigError::MissingSetting));
        let mut tx = ConfigTransaction::<1>::new(service.revision());
        tx.push(ConfigUpdate::new(setting, write, roles.policy_value().unwrap())).unwrap();
        let rev = service.commit(&caps, control, &tx).unwrap();
        assert_eq!(check(&service, control, read, rev, PURPOSE, CHANNEL, &roles), Ok(()));
        assert!(check(&service, wrong_owner, read, rev, PURPOSE, CHANNEL, &roles).is_err());
        assert!(check(&service, control, foreign, rev, PURPOSE, CHANNEL, &roles).is_err());
        assert!(check(&service, control, write, rev, PURPOSE, CHANNEL, &roles).is_err());
        assert!(check(&service, control, read, rev, b"release", CHANNEL, &roles).is_err());
        assert!(check(&service, control, read, rev, PURPOSE, b"Stable", &roles).is_err());
        assert!(check(&service, control, read, rev, PURPOSE, CHANNEL, &swapped).is_err());
        let mut tx = ConfigTransaction::<1>::new(rev);
        tx.push(ConfigUpdate::new(setting, write, ConfigValue::bytes(&[]).unwrap())).unwrap();
        let disabled = service.commit(&caps, control, &tx).unwrap();
        assert_eq!(check(&service, control, read, rev, PURPOSE, CHANNEL, &roles), Err(ConfigError::RevisionConflict { current: disabled }));
        assert!(check(&service, control, read, disabled, PURPOSE, CHANNEL, &roles).is_err());
    }
}

#[cfg(test)]
#[path = "witness_roster_fixture.rs"]
mod witness_roster_fixture;
