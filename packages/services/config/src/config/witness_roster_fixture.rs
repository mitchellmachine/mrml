//! Fixture-only selection of witness pins from a separate committed Config setting.
use super::*;

#[derive(Debug, PartialEq, Eq)]
struct Roster([[u8; 32]; 2]);

impl Roster {
    fn new(keys: [[u8; 32]; 2], roles: &OnlineUpdateKeyRoles) -> Result<Self, ConfigError> {
        if keys[0] >= keys[1] || keys[0] == [0; 32] {
            return Err(ConfigError::InvalidValue);
        }
        let roster = Self(keys);
        roster.require_independence(roles)?;
        Ok(roster)
    }

    fn require_independence(&self, roles: &OnlineUpdateKeyRoles) -> Result<(), ConfigError> {
        if self
            .0
            .iter()
            .map(|key| Sha3_512::digest(key))
            .any(|id| id == roles.release || id == roles.statement)
        {
            return Err(ConfigError::InvalidValue);
        }
        Ok(())
    }

    fn value(&self, roles: &OnlineUpdateKeyRoles) -> Result<ConfigValue, ConfigError> {
        self.require_independence(roles)?;
        let mut digest = Sha3_512::new();
        digest.update(b"MRML offline fixture witnessed update roster v1\0");
        digest.update(PURPOSE);
        digest.update(CHANNEL);
        digest.update(&roles.release);
        digest.update(&roles.statement);
        for key in &self.0 {
            digest.update(key);
        }
        ConfigValue::bytes(&digest.finalize())
    }
}

#[derive(Clone, Copy)]
struct CommittedSetting {
    id: SettingId,
    read: Capability,
    revision: u64,
}

/// Borrows the checked pins for the duration of the Config snapshot. This is
/// fixture evidence only. No witness head or Deployment authorization results.
fn select<'a, const S: usize, const A: usize>(
    config: &'a ConfigurationService<S, A>,
    caps: &impl CapabilityAuthorizer,
    owner: Capability,
    signer_setting: CommittedSetting,
    witness_setting: CommittedSetting,
    roles: &OnlineUpdateKeyRoles,
    proposed: &'a Roster,
) -> Result<&'a Roster, ConfigError> {
    config.check_online_update_policy(
        caps,
        owner,
        signer_setting.read,
        signer_setting.id,
        signer_setting.revision,
        PURPOSE,
        CHANNEL,
        roles,
    )?;
    let schema = &config.entry(witness_setting.id)?.schema;
    if schema.object == config.entry(signer_setting.id)?.schema.object
        || schema.constraint != (Constraint::Bytes { maximum_length: 64 })
    {
        return Err(ConfigError::InvalidSchema);
    }
    let record = config.read(caps, witness_setting.read, witness_setting.id)?;
    let value = record.value.ok_or(ConfigError::MissingSetting)?;
    if witness_setting.revision == 0 || witness_setting.revision != record.revision {
        return Err(ConfigError::RevisionConflict {
            current: record.revision,
        });
    }
    if value != proposed.value(roles)? {
        return Err(ConfigError::InvalidValue);
    }
    Ok(proposed)
}

#[test]
fn witness_pins_require_the_independently_committed_owner_roster() {
    use mrml_crypto::ed25519_public;

    let root = ObjectId(700);
    let signer_object = ObjectId(701);
    let witness_object = ObjectId(702);
    let signer_id = SettingId::new(1).unwrap();
    let witness_id = SettingId::new(2).unwrap();
    let schemas = [
        SettingSchema::bytes(signer_id, signer_object, 64).unwrap(),
        SettingSchema::bytes(witness_id, witness_object, 64).unwrap(),
    ];
    let mut config = ConfigurationService::<2, 8>::new(root, &schemas).unwrap();
    let mut caps = CapabilitySpace::<6>::new();
    let owner = caps.insert(root, Rights::CONTROL).unwrap();
    let signer_write = caps.insert(signer_object, Rights::WRITE).unwrap();
    let witness_write = caps.insert(witness_object, Rights::WRITE).unwrap();
    let signer_read = caps.insert(signer_object, Rights::READ).unwrap();
    let witness_read = caps.insert(witness_object, Rights::READ).unwrap();
    let other_owner = caps.insert(witness_object, Rights::CONTROL).unwrap();

    let release = ed25519_public(&[1; 32]);
    let statement = ed25519_public(&[2; 32]);
    let roles = OnlineUpdateKeyRoles::new(Sha3_512::digest(&release), Sha3_512::digest(&statement))
        .unwrap();
    let mut keys = [ed25519_public(&[3; 32]), ed25519_public(&[4; 32])];
    keys.sort_unstable();
    let approved = Roster::new(keys, &roles).unwrap();
    assert!(Roster::new([keys[1], keys[0]], &roles).is_err());
    assert!(Roster::new([keys[0]; 2], &roles).is_err());
    for signing_key in [release, statement] {
        let mut overlap = [signing_key, keys[0]];
        overlap.sort_unstable();
        assert!(Roster::new(overlap, &roles).is_err());
    }
    let mut substitutes = [ed25519_public(&[5; 32]), ed25519_public(&[6; 32])];
    substitutes.sort_unstable();
    let alternate = Roster::new(substitutes, &roles).unwrap();

    let mut tx = ConfigTransaction::<1>::new(config.revision());
    tx.push(ConfigUpdate::new(
        signer_id,
        signer_write,
        roles.policy_value().unwrap(),
    ))
    .unwrap();
    let signer = CommittedSetting {
        id: signer_id,
        read: signer_read,
        revision: config.commit(&caps, owner, &tx).unwrap(),
    };
    let mut witness = CommittedSetting {
        id: witness_id,
        read: witness_read,
        revision: 0,
    };
    assert_eq!(
        select(&config, &caps, owner, signer, witness, &roles, &approved),
        Err(ConfigError::MissingSetting)
    );

    let store = |config: &mut ConfigurationService<2, 8>, value| {
        let mut tx = ConfigTransaction::<1>::new(config.revision());
        tx.push(ConfigUpdate::new(witness_id, witness_write, value))
            .unwrap();
        config.commit(&caps, owner, &tx).unwrap()
    };
    witness.revision = store(&mut config, approved.value(&roles).unwrap());
    assert_eq!(
        select(&config, &caps, owner, signer, witness, &roles, &approved),
        Ok(&approved)
    );
    assert!(select(&config, &caps, owner, signer, witness, &roles, &alternate).is_err());
    assert!(
        select(
            &config,
            &caps,
            other_owner,
            signer,
            witness,
            &roles,
            &approved
        )
        .is_err()
    );
    let wrong_read = CommittedSetting {
        read: signer_read,
        ..witness
    };
    assert!(select(&config, &caps, owner, signer, wrong_read, &roles, &approved).is_err());
    assert!(select(&config, &caps, owner, signer, signer, &roles, &approved).is_err());

    let revision = store(&mut config, alternate.value(&roles).unwrap());
    assert_eq!(
        select(&config, &caps, owner, signer, witness, &roles, &approved),
        Err(ConfigError::RevisionConflict { current: revision }),
    );
    witness.revision = revision;
    assert_eq!(
        select(&config, &caps, owner, signer, witness, &roles, &alternate),
        Ok(&alternate)
    );
    assert!(select(&config, &caps, owner, signer, witness, &roles, &approved).is_err());
}

#[path = "retained_head_fixture.rs"]
mod retained_head_fixture;
