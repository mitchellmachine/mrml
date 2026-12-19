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

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
mod hosted_statement_retention {
    use super::*;
    use crate::tests::offline_metadata_diagnostic::ReportBytes;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct HostedPolicyIdentity {
        root: ObjectId,
        object: ObjectId,
        setting: SettingId,
        policy_value: ConfigValue,
    }

    // This in-memory snapshot stays with the hosted owner and survives only
    // a reader restart. The v1 report remains the display payload.
    struct HostedHistoricalReport {
        policy: HostedPolicyIdentity,
        revision: u64,
        report: ReportBytes,
    }

    impl HostedHistoricalReport {
        fn restart_reader(&self) -> RestartedReportConsumer {
            RestartedReportConsumer::from_history(self.report.clone())
        }
    }

    // One owner-local slot. Its populated state can only come from this
    // Config instance's verifier, and observing it only returns status.
    struct HostedStatementOwner<'a, C, const S: usize, const A: usize> {
        config: &'a mut ConfigurationService<S, A>,
        caps: &'a C,
        control: Capability,
        policy_read: Capability,
        setting: SettingId,
        retained: Option<CheckedOnlineStatement>,
    }

    impl<'a, C: CapabilityAuthorizer, const S: usize, const A: usize>
        HostedStatementOwner<'a, C, S, A>
    {
        fn new(
            config: &'a mut ConfigurationService<S, A>,
            caps: &'a C,
            control: Capability,
            policy_read: Capability,
            setting: SettingId,
        ) -> Result<Self, ConfigError> {
            config.observe_offline_statement(
                caps,
                control,
                policy_read,
                OfflineStatementInput::Absent(setting),
            )?;
            Ok(Self { config, caps, control, policy_read, setting, retained: None })
        }

        fn verify_and_retain(
            &mut self,
            roles: OnlineUpdateKeyRoles,
            key: &[u8; 32],
            release: &[u8],
            statement: &[u8],
            signature: &[u8; 64],
        ) -> Result<(), ConfigError> {
            let revision = self.config.read(self.caps, self.policy_read, self.setting)?.revision;
            let checked = self.config.verify_online_statement(
                self.caps,
                self.control,
                self.policy_read,
                self.setting,
                revision,
                roles,
                key,
                release,
                statement,
                signature,
            )?;
            self.retained = Some(checked);
            Ok(())
        }

        fn save_history(
            &self,
            read: Capability,
        ) -> Result<Option<HostedHistoricalReport>, ConfigError> {
            let observed = self.observe(read)?;
            let Some(checked) = &self.retained else {
                return Ok(None);
            };
            let policy = HostedPolicyIdentity {
                root: checked.root,
                object: checked.object,
                setting: checked.setting,
                policy_value: checked.roles.policy_value()?,
            };
            Ok(Some(HostedHistoricalReport {
                policy,
                revision: checked.setting_revision(),
                report: ReportBytes::from_observation(observed),
            }))
        }

        fn read_history<'h, const N: usize>(
            &self,
            read: Capability,
            policy: HostedPolicyIdentity,
            revision: u64,
            history: &'h [HostedHistoricalReport; N],
        ) -> Result<Option<&'h HostedHistoricalReport>, ConfigError> {
            self.config.observe_offline_statement(
                self.caps,
                self.control,
                read,
                OfflineStatementInput::Absent(self.setting),
            )?;
            if policy.root != self.config.root
                || policy.setting != self.setting
                || policy.object != self.config.entry(self.setting)?.schema.object
            {
                return Err(ConfigError::WrongObject);
            }
            Ok(history
                .iter()
                .find(|entry| entry.policy == policy && entry.revision == revision))
        }

        fn observe(&self, read: Capability) -> Result<OfflineStatementStatus, ConfigError> {
            let input = match &self.retained {
                None => OfflineStatementInput::Absent(self.setting),
                Some(evidence) => OfflineStatementInput::Checked {
                    evidence,
                    expected: OfflineStatementIdentity {
                        statement_digest: *evidence.statement_digest(),
                        release_digest: *evidence.release_digest(),
                        config_revision: evidence.setting_revision(),
                    },
                },
            };
            self.config.observe_offline_statement(self.caps, self.control, read, input)
        }
    }

    struct RestartedReportConsumer {
        historical: ReportBytes,
        current: Option<ReportBytes>,
    }

    impl RestartedReportConsumer {
        fn from_history(historical: ReportBytes) -> Self {
            Self { historical, current: None }
        }

        fn apply_observation(
            &mut self,
            observation: Result<OfflineStatementStatus, ConfigError>,
        ) -> Result<(), ConfigError> {
            self.current = None;
            self.current = Some(ReportBytes::from_observation(observation?));
            Ok(())
        }
    }

    fn print_operator_report(
        label: &str,
        report: Option<&ReportBytes>,
        interval: Option<(u64, u64)>,
    ) {
        extern crate std;

        let Some(report) = report else {
            std::println!("{label} | no current report");
            return;
        };
        let (integrity, freshness, revision) = report.read(interval).unwrap();
        let revision = match revision {
            Some(revision) => std::format!("observed policy revision {revision}"),
            None => std::string::String::from("no observed policy revision"),
        };
        std::println!("{label} | {integrity} | {revision} | {freshness}");
    }

    #[test]
    fn switched_policy_displays_only_the_new_owner_observation() {
        extern crate std;

        let setting = SettingId::new(1).unwrap();
        let unrelated = SettingId::new(2).unwrap();
        let root = ObjectId(700);
        let policy_object = ObjectId(701);
        let other_object = ObjectId(702);
        let schemas = [
            SettingSchema::bytes(setting, policy_object, 64).unwrap(),
            SettingSchema::boolean(unrelated, other_object).unwrap(),
        ];
        let mut config = ConfigurationService::<2, 8>::new(root, &schemas).unwrap();
        let mut caps = CapabilitySpace::<4>::new();
        let control = caps.insert(root, Rights::CONTROL).unwrap();
        let read = caps.insert(policy_object, Rights::READ).unwrap();
        let write = caps.insert(policy_object, Rights::WRITE).unwrap();
        let other_write = caps.insert(other_object, Rights::WRITE).unwrap();

        let (encoded, length, signer, _) = crate::tests::configuration_release_records();
        let release = &encoded[..length];
        let statement = crate::tests::configuration_online_statement(release);
        let first_seed = [0x42; 32];
        let second_seed = [0x43; 32];
        let first_key = mrml_crypto::ed25519_public(&first_seed);
        let second_key = mrml_crypto::ed25519_public(&second_seed);
        let first_roles =
            || OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&first_key)).unwrap();
        let second_roles =
            || OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&second_key)).unwrap();
        let first_signature = mrml_crypto::ed25519_sign(&first_seed, &statement);
        let second_signature = mrml_crypto::ed25519_sign(&second_seed, &statement);
        let first_policy = first_roles().policy_value().unwrap();
        let second_policy = second_roles().policy_value().unwrap();
        assert_ne!(first_policy, second_policy);

        let mut initial = ConfigTransaction::<1>::new(0);
        initial
            .push(ConfigUpdate::new(setting, write, first_policy))
            .unwrap();
        assert_eq!(config.commit(&caps, control, &initial), Ok(1));
        let mut owner =
            HostedStatementOwner::new(&mut config, &caps, control, read, setting).unwrap();
        std::println!("Offline update metadata fixture");
        let startup = ReportBytes::from_observation(owner.observe(read).unwrap());
        assert_eq!(
            startup.read(None),
            Ok((
                "Integrity: unverified",
                "Freshness: statement evidence not supplied",
                None
            ))
        );
        print_operator_report("Startup current", Some(&startup), None);

        owner
            .verify_and_retain(
                first_roles(),
                &first_key,
                release,
                &statement,
                &first_signature,
            )
            .unwrap();

        let first = owner.observe(read).unwrap();
        let mut consumer =
            RestartedReportConsumer::from_history(ReportBytes::from_observation(first));
        assert_eq!(consumer.apply_observation(Ok(first)), Ok(()));
        let first_bytes = *consumer.historical.as_bytes();
        let interval = Some((10, 20)); // Declared by the synthetic statement.
        let first_display = Ok((
            "Integrity: verified",
            "Freshness: statement interval not evaluated",
            Some(1),
        ));

        print_operator_report(
            "First verified current",
            consumer.current.as_ref(),
            interval,
        );

        let mut unrelated_update = ConfigTransaction::<1>::new(1);
        unrelated_update
            .push(ConfigUpdate::new(
                unrelated,
                other_write,
                ConfigValue::boolean(true),
            ))
            .unwrap();
        assert_eq!(
            owner.config.commit(&caps, control, &unrelated_update),
            Ok(2)
        );
        assert_eq!(consumer.apply_observation(owner.observe(read)), Ok(()));
        assert_eq!(consumer.current.as_ref().unwrap().as_bytes(), &first_bytes);
        print_operator_report(
            "After unrelated update",
            consumer.current.as_ref(),
            interval,
        );

        let mut change = ConfigTransaction::<1>::new(2);
        change
            .push(ConfigUpdate::new(setting, write, second_policy))
            .unwrap();
        assert_eq!(owner.config.commit(&caps, control, &change), Ok(3));
        assert_eq!(
            consumer.apply_observation(owner.observe(read)),
            Err(ConfigError::RevisionConflict { current: 3 })
        );
        assert!(consumer.current.is_none());
        print_operator_report(
            "After selected-policy change",
            consumer.current.as_ref(),
            interval,
        );
        assert_eq!(consumer.historical.read(interval), first_display);
        assert_eq!(
            owner.verify_and_retain(
                first_roles(),
                &first_key,
                release,
                &statement,
                &first_signature
            ),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            consumer.apply_observation(owner.observe(read)),
            Err(ConfigError::RevisionConflict { current: 3 })
        );
        assert!(consumer.current.is_none());

        let mut consumer = RestartedReportConsumer::from_history(consumer.historical);
        assert!(consumer.current.is_none());
        print_operator_report("Restart current", consumer.current.as_ref(), interval);
        print_operator_report(
            "Restart saved history",
            Some(&consumer.historical),
            interval,
        );

        owner
            .verify_and_retain(
                second_roles(),
                &second_key,
                release,
                &statement,
                &second_signature,
            )
            .unwrap();
        let second = owner.observe(read).unwrap();
        let second_saved = ReportBytes::from_observation(second);
        assert_eq!(consumer.apply_observation(Ok(second)), Ok(()));
        let second_display = Ok((
            "Integrity: verified",
            "Freshness: statement interval not evaluated",
            Some(3),
        ));

        let mut stale_change = ConfigTransaction::<1>::new(2);
        stale_change
            .push(ConfigUpdate::new(setting, write, first_policy))
            .unwrap();
        assert_eq!(
            owner.config.commit(&caps, control, &stale_change),
            Err(ConfigError::RevisionConflict { current: 3 })
        );
        assert_eq!(owner.config.revision(), 3);
        let active = owner.config.read(&caps, read, setting).unwrap();
        assert_eq!(active.revision, 3);
        assert_eq!(active.value, Some(second_policy));
        // Refresh from the owner so a cached current report cannot hide a change.
        assert_eq!(consumer.apply_observation(owner.observe(read)), Ok(()));

        assert_eq!(consumer.historical.as_bytes(), &first_bytes);
        assert_eq!(consumer.historical.read(interval), first_display);
        assert_eq!(second_saved.read(interval), second_display);
        let current = consumer.current.as_ref().unwrap();
        assert_ne!(current.as_bytes(), &first_bytes);
        assert_eq!(current.as_bytes(), second_saved.as_bytes());
        assert_eq!(current.read(interval), second_display);
        print_operator_report("Current after owner verification", Some(current), interval);
        print_operator_report("Saved newer report", Some(&second_saved), interval);

        let second_bytes = *second_saved.as_bytes();
        // Selecting the first policy again creates a new revision. Neither
        // retained report can supply the current observation for it.
        let mut restore = ConfigTransaction::<1>::new(3);
        restore
            .push(ConfigUpdate::new(setting, write, first_policy))
            .unwrap();
        assert_eq!(owner.config.commit(&caps, control, &restore), Ok(4));
        assert_eq!(
            consumer.apply_observation(owner.observe(read)),
            Err(ConfigError::RevisionConflict { current: 4 })
        );
        assert!(consumer.current.is_none());
        assert_eq!(consumer.historical.read(interval), first_display);
        assert_eq!(second_saved.read(interval), second_display);

        owner
            .verify_and_retain(
                first_roles(),
                &first_key,
                release,
                &statement,
                &first_signature,
            )
            .unwrap();
        assert_eq!(consumer.apply_observation(owner.observe(read)), Ok(()));
        assert_eq!(
            consumer.current.as_ref().unwrap().read(interval),
            Ok((
                "Integrity: verified",
                "Freshness: statement interval not evaluated",
                Some(4),
            ))
        );
        assert_eq!(consumer.historical.as_bytes(), &first_bytes);
        assert_eq!(second_saved.as_bytes(), &second_bytes);
        std::println!("End offline update metadata fixture");
    }

    #[test]
    fn independent_offline_views_keep_history_in_their_owner_scope() {
        let setting = SettingId::new(1).unwrap();
        let mut caps = CapabilitySpace::<6>::new();
        let mut setup = |root, object| {
            let schemas = [SettingSchema::bytes(setting, object, 64).unwrap()];
            let config = ConfigurationService::<1, 8>::new(root, &schemas).unwrap();
            let control = caps.insert(root, Rights::CONTROL).unwrap();
            let read = caps.insert(object, Rights::READ).unwrap();
            let write = caps.insert(object, Rights::WRITE).unwrap();
            (config, control, read, write)
        };
        let (mut left, left_control, left_read, left_write) = setup(ObjectId(700), ObjectId(701));
        let (mut right, right_control, right_read, right_write) =
            setup(ObjectId(710), ObjectId(711));
        let left_grant = (left_control, left_write);
        let right_grant = (right_control, right_write);
        let commit_policy =
            |config: &mut ConfigurationService<1, 8>, (control, write), expected, policy| {
                let mut transaction = ConfigTransaction::<1>::new(expected);
                transaction
                    .push(ConfigUpdate::new(setting, write, policy))
                    .unwrap();
                config.commit(&caps, control, &transaction)
            };

        let (encoded, length, signer, _) = crate::tests::configuration_release_records();
        let release = &encoded[..length];
        let statement = crate::tests::configuration_online_statement(release);
        let signed_fixture = |seed: [u8; 32]| {
            let key = mrml_crypto::ed25519_public(&seed);
            let key_id = Sha3_512::digest(&key);
            let signature = mrml_crypto::ed25519_sign(&seed, &statement);
            (key_id, key, signature)
        };
        let first = signed_fixture([0x42; 32]);
        let second = signed_fixture([0x43; 32]);
        let roles = |key_id| OnlineUpdateKeyRoles::new(signer, key_id).unwrap();
        let first_policy = roles(first.0).policy_value().unwrap();
        let second_policy = roles(second.0).policy_value().unwrap();
        assert_ne!(first_policy, second_policy);
        // Distinct local revisions make any mix-up visible in the displayed values.
        assert_eq!(commit_policy(&mut left, left_grant, 0, first_policy), Ok(1));
        assert_eq!(commit_policy(&mut left, left_grant, 1, first_policy), Ok(2));
        assert_eq!(
            commit_policy(&mut right, right_grant, 0, second_policy),
            Ok(1)
        );

        let mut left_owner =
            HostedStatementOwner::new(&mut left, &caps, left_control, left_read, setting).unwrap();
        let mut right_owner =
            HostedStatementOwner::new(&mut right, &caps, right_control, right_read, setting)
                .unwrap();
        let verify =
            |owner: &mut HostedStatementOwner<'_, _, 1, 8>,
             (key_id, key, signature): &([u8; 64], [u8; 32], [u8; 64])| {
                owner
                    .verify_and_retain(roles(*key_id), key, release, &statement, signature)
                    .unwrap();
            };
        verify(&mut left_owner, &first);
        verify(&mut right_owner, &second);

        let left_observation = left_owner.observe(left_read).unwrap();
        let right_observation = right_owner.observe(right_read).unwrap();
        let mut left_view =
            RestartedReportConsumer::from_history(ReportBytes::from_observation(left_observation));
        let mut right_view =
            RestartedReportConsumer::from_history(ReportBytes::from_observation(right_observation));
        let left_saved = *left_view.historical.as_bytes();
        let right_saved = *right_view.historical.as_bytes();
        assert!(left_view.current.is_none());
        assert!(right_view.current.is_none());
        left_view.apply_observation(Ok(left_observation)).unwrap();
        right_view.apply_observation(Ok(right_observation)).unwrap();

        let interval = Some((10, 20)); // Declared by the synthetic statement.
        let verified_display = |revision| {
            Ok((
                "Integrity: verified",
                "Freshness: statement interval not evaluated",
                Some(revision),
            ))
        };
        let current =
            |view: &RestartedReportConsumer| view.current.as_ref().unwrap().read(interval);
        assert_eq!(current(&left_view), verified_display(2));
        assert_eq!(current(&right_view), verified_display(1));

        assert_eq!(
            commit_policy(left_owner.config, left_grant, 2, second_policy),
            Ok(3)
        );
        assert_eq!(
            left_view.apply_observation(left_owner.observe(left_read)),
            Err(ConfigError::RevisionConflict { current: 3 })
        );
        assert!(left_view.current.is_none());
        right_view
            .apply_observation(right_owner.observe(right_read))
            .unwrap();
        assert_eq!(current(&right_view), verified_display(1));

        let mut left_view = RestartedReportConsumer::from_history(left_view.historical);
        assert!(left_view.current.is_none());
        verify(&mut left_owner, &second);
        left_view
            .apply_observation(left_owner.observe(left_read))
            .unwrap();

        assert_eq!(current(&left_view), verified_display(3));
        assert_eq!(current(&right_view), verified_display(1));
        assert_eq!(left_view.historical.read(interval), verified_display(2));
        assert_eq!(right_view.historical.read(interval), verified_display(1));
        assert_eq!(left_view.historical.as_bytes(), &left_saved);
        assert_eq!(right_view.historical.as_bytes(), &right_saved);
    }

    #[test]
    fn hosted_history_selects_exact_policy_and_revision() {
        let setting = SettingId::new(1).unwrap();
        let other_setting = SettingId::new(2).unwrap();
        let other_object = ObjectId(702);
        let mut caps = CapabilitySpace::<7>::new();
        let mut setup = |root, object, schemas: &[SettingSchema]| {
            let config = ConfigurationService::<2, 8>::new(root, schemas).unwrap();
            let control = caps.insert(root, Rights::CONTROL).unwrap();
            let read = caps.insert(object, Rights::READ).unwrap();
            let write = caps.insert(object, Rights::WRITE).unwrap();
            (config, control, read, write)
        };
        let (mut left, left_control, left_read, left_write) = setup(
            ObjectId(700),
            ObjectId(701),
            &[
                SettingSchema::bytes(setting, ObjectId(701), 64).unwrap(),
                SettingSchema::bytes(other_setting, other_object, 64).unwrap(),
            ],
        );
        let (mut right, right_control, right_read, right_write) = setup(
            ObjectId(710),
            ObjectId(711),
            &[SettingSchema::bytes(setting, ObjectId(711), 64).unwrap()],
        );
        let other_read = caps.insert(other_object, Rights::READ).unwrap();

        let (encoded, length, signer, _) = crate::tests::configuration_release_records();
        let release = &encoded[..length];
        let statement = crate::tests::configuration_online_statement(release);
        let verify = |config: &mut ConfigurationService<2, 8>,
                      (control, read, write),
                      prior_revision: u64,
                      seed: [u8; 32]| {
            let key = mrml_crypto::ed25519_public(&seed);
            let roles = OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&key)).unwrap();
            let mut initial = ConfigTransaction::<1>::new(prior_revision);
            initial
                .push(ConfigUpdate::new(
                    setting,
                    write,
                    roles.policy_value().unwrap(),
                ))
                .unwrap();
            assert_eq!(
                config.commit(&caps, control, &initial),
                Ok(prior_revision + 1)
            );
            let mut owner =
                HostedStatementOwner::new(config, &caps, control, read, setting).unwrap();
            assert!(owner.save_history(read).unwrap().is_none());
            let signature = mrml_crypto::ed25519_sign(&seed, &statement);
            owner
                .verify_and_retain(roles, &key, release, &statement, &signature)
                .unwrap();
            owner.save_history(read).unwrap().unwrap()
        };
        let history = [
            verify(
                &mut left,
                (left_control, left_read, left_write),
                0,
                [0x42; 32],
            ),
            verify(
                &mut right,
                (right_control, right_read, right_write),
                0,
                [0x43; 32],
            ),
            verify(
                &mut left,
                (left_control, left_read, left_write),
                1,
                [0x43; 32],
            ),
        ];
        assert_eq!(history[0].report.as_bytes(), history[1].report.as_bytes());
        assert_ne!(history[0].policy, history[1].policy);
        let first_policy = history[0].policy;
        let replacement_policy = history[2].policy;
        assert_eq!(first_policy.root, replacement_policy.root);
        assert_eq!(first_policy.object, replacement_policy.object);
        assert_eq!(first_policy.setting, replacement_policy.setting);
        assert_ne!(first_policy.policy_value, replacement_policy.policy_value);

        // Rebuild the reader-facing owner adapter without a retained statement.
        let mut left_owner =
            HostedStatementOwner::new(&mut left, &caps, left_control, left_read, setting).unwrap();
        let right_owner =
            HostedStatementOwner::new(&mut right, &caps, right_control, right_read, setting)
                .unwrap();
        assert!(left_owner.save_history(left_read).unwrap().is_none());
        let left_saved = left_owner
            .read_history(left_read, history[0].policy, 1, &history)
            .unwrap()
            .unwrap();
        let right_saved = right_owner
            .read_history(right_read, history[1].policy, 1, &history)
            .unwrap()
            .unwrap();
        assert!(core::ptr::eq(left_saved, &history[0]));
        assert!(core::ptr::eq(right_saved, &history[1]));
        let replacement_saved = left_owner
            .read_history(left_read, replacement_policy, 2, &history)
            .unwrap()
            .unwrap();
        assert!(core::ptr::eq(replacement_saved, &history[2]));
        assert!(
            left_owner
                .read_history(left_read, replacement_policy, 1, &history)
                .unwrap()
                .is_none()
        );
        assert!(
            left_owner
                .read_history(left_read, first_policy, 2, &history)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            left_owner.read_history(left_read, history[1].policy, 1, &history),
            Err(ConfigError::WrongObject)
        ));
        assert!(matches!(
            left_owner.read_history(right_read, history[0].policy, 1, &history),
            Err(ConfigError::WrongObject)
        ));

        let mut left_reader = left_saved.restart_reader();
        let right_reader = right_saved.restart_reader();
        assert!(left_reader.current.is_none());
        assert!(right_reader.current.is_none());

        let saved_bytes = *left_reader.historical.as_bytes();
        assert_eq!(
            left_reader.historical.read(None),
            Ok((
                "Integrity: verified",
                "Freshness: statement evidence not supplied",
                Some(1),
            ))
        );
        assert_eq!(left_reader.historical.as_bytes(), &saved_bytes);
        assert!(left_reader.current.is_none());

        let interval = Some((10, 20));
        let display = (
            "Integrity: verified",
            "Freshness: statement interval not evaluated",
            Some(1),
        );
        assert_eq!(left_reader.historical.read(interval), Ok(display));
        assert_eq!(right_reader.historical.read(interval), Ok(display));

        let seed = [0x43; 32];
        let key = mrml_crypto::ed25519_public(&seed);
        let roles = OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&key)).unwrap();
        let signature = mrml_crypto::ed25519_sign(&seed, &statement);
        left_owner
            .verify_and_retain(roles, &key, release, &statement, &signature)
            .unwrap();
        left_reader
            .apply_observation(left_owner.observe(left_read))
            .unwrap();
        assert_eq!(
            left_reader.current.as_ref().unwrap().read(interval),
            Ok((display.0, display.1, Some(2)))
        );
        assert!(right_reader.current.is_none());
        assert_eq!(
            left_reader.historical.as_bytes(),
            history[0].report.as_bytes()
        );
        assert_eq!(
            right_reader.historical.as_bytes(),
            history[1].report.as_bytes()
        );

        // A valid read capability for a different setting under the same root
        // does not select this saved report.
        let other_scope =
            HostedStatementOwner::new(&mut left, &caps, left_control, other_read, other_setting)
                .unwrap();
        assert_eq!(other_scope.observe(other_read).unwrap().policy_revision(), None);
        assert!(matches!(
            other_scope.read_history(other_read, first_policy, 1, &history),
            Err(ConfigError::WrongObject)
        ));

        let original_scope =
            HostedStatementOwner::new(&mut left, &caps, left_control, left_read, setting).unwrap();
        let saved = original_scope
            .read_history(left_read, first_policy, 1, &history)
            .unwrap()
            .unwrap();
        assert!(core::ptr::eq(saved, &history[0]));
        assert_eq!(saved.report.read(interval), Ok(display));
    }

    #[test]
    fn hosted_owner_observes_only_its_retained_verified_statement() {
        let setting = SettingId::new(1).unwrap();
        let unrelated = SettingId::new(2).unwrap();
        let root = ObjectId(700);
        let policy_object = ObjectId(701);
        let other_object = ObjectId(702);
        let schemas = [
            SettingSchema::bytes(setting, policy_object, 64).unwrap(),
            SettingSchema::boolean(unrelated, other_object).unwrap(),
        ];
        let mut config = ConfigurationService::<2, 8>::new(root, &schemas).unwrap();
        let mut caps = CapabilitySpace::<5>::new();
        let control = caps.insert(root, Rights::CONTROL).unwrap();
        let read = caps.insert(policy_object, Rights::READ).unwrap();
        let write = caps.insert(policy_object, Rights::WRITE).unwrap();
        let other_read = caps.insert(other_object, Rights::READ).unwrap();
        let other_write = caps.insert(other_object, Rights::WRITE).unwrap();

        let (encoded, length, signer, _) = crate::tests::configuration_release_records();
        let release = &encoded[..length];
        let seed = [0x42; 32];
        let key = mrml_crypto::ed25519_public(&seed);
        let roles = || OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&key)).unwrap();
        let policy = roles().policy_value().unwrap();
        let statement = crate::tests::configuration_online_statement(release);
        let signature = mrml_crypto::ed25519_sign(&seed, &statement);

        let mut initial = ConfigTransaction::<1>::new(0);
        initial.push(ConfigUpdate::new(setting, write, policy)).unwrap();
        assert_eq!(config.commit(&caps, control, &initial), Ok(1));
        let mut owner = HostedStatementOwner::new(&mut config, &caps, control, read, setting)
            .unwrap();

        let mut displayed = owner.observe(read).map(ReportBytes::from_observation);
        assert_eq!(
            displayed.as_ref().unwrap().read(None),
            Ok(("Integrity: unverified", "Freshness: statement evidence not supplied", None))
        );
        assert_eq!(owner.observe(other_read), Err(ConfigError::WrongObject));

        owner.verify_and_retain(roles(), &key, release, &statement, &signature).unwrap();
        let interval = Some((10, 20)); // Declared by the synthetic statement.
        displayed = owner.observe(read).map(ReportBytes::from_observation);
        let saved = displayed.unwrap();
        let first_display = saved.read(interval);
        assert_eq!(
            first_display,
            Ok(("Integrity: verified", "Freshness: statement interval not evaluated", Some(1)))
        );
        let first_bytes = *saved.as_bytes();
        assert_eq!(owner.observe(other_read), Err(ConfigError::WrongObject));

        let mut other = ConfigTransaction::<1>::new(1);
        other.push(ConfigUpdate::new(unrelated, other_write, ConfigValue::boolean(true)))
            .unwrap();
        assert_eq!(owner.config.commit(&caps, control, &other), Ok(2));
        displayed = owner.observe(read).map(ReportBytes::from_observation);
        let unchanged = displayed.unwrap();
        assert_eq!(unchanged.as_bytes(), &first_bytes);
        assert_eq!(unchanged.read(interval), first_display);

        let mut same_policy = ConfigTransaction::<1>::new(2);
        same_policy.push(ConfigUpdate::new(setting, write, policy)).unwrap();
        assert_eq!(owner.config.commit(&caps, control, &same_policy), Ok(3));
        assert_eq!(owner.observe(read), Err(ConfigError::RevisionConflict { current: 3 }));

        // The failed selection cannot replace the retained statement.
        let wrong_roles = OnlineUpdateKeyRoles::new([1; 64], [2; 64]).unwrap();
        assert_eq!(
            owner.verify_and_retain(wrong_roles, &key, release, &statement, &signature),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(owner.observe(read), Err(ConfigError::RevisionConflict { current: 3 }));

        let mut restarted = RestartedReportConsumer::from_history(saved);
        assert!(restarted.current.is_none());
        assert_eq!(restarted.historical.read(interval), first_display);
        assert_eq!(
            restarted.apply_observation(owner.observe(other_read)),
            Err(ConfigError::WrongObject)
        );
        assert!(restarted.current.is_none());
        assert_eq!(
            restarted.apply_observation(owner.observe(read)),
            Err(ConfigError::RevisionConflict { current: 3 })
        );
        assert!(restarted.current.is_none());

        owner.verify_and_retain(roles(), &key, release, &statement, &signature).unwrap();
        assert_eq!(restarted.apply_observation(owner.observe(read)), Ok(()));
        let current = restarted.current.as_ref().unwrap();
        assert_eq!(
            current.read(interval),
            Ok(("Integrity: verified", "Freshness: statement interval not evaluated", Some(3)))
        );
        assert_ne!(current.as_bytes(), &first_bytes);
        assert_eq!(restarted.historical.as_bytes(), &first_bytes);
        assert_eq!(restarted.historical.read(interval), first_display);

        let mut disabled = ConfigTransaction::<1>::new(3);
        let empty = ConfigValue::bytes(&[]).unwrap();
        disabled.push(ConfigUpdate::new(setting, write, empty)).unwrap();
        assert_eq!(owner.config.commit(&caps, control, &disabled), Ok(4));
        assert_eq!(
            restarted.apply_observation(owner.observe(read)),
            Err(ConfigError::RevisionConflict { current: 4 })
        );
        assert!(restarted.current.is_none());
        assert_eq!(restarted.historical.as_bytes(), &first_bytes);
        assert_eq!(restarted.historical.read(interval), first_display);
        assert_eq!(
            owner.verify_and_retain(roles(), &key, release, &statement, &signature),
            Err(ConfigError::InvalidValue)
        );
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
