use super::*;
use mrml_crypto::Sha3_512;

const PURPOSE: &[u8] = b"MRML-ONLINE-RELEASE-VALIDITY\0\x01\x00";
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

impl<const S: usize, const A: usize> ConfigurationService<S, A> {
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
