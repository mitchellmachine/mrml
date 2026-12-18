//! Device-free consumer of a pinned Config checkpoint. A production recovery
//! owner must supply the current checkpoint and witness floor independently.
use super::*;
extern crate std;

use mrml_tor_metadata::TorMetadataService;

#[path = "../../../deployment/src/witnessed_history_fixture.rs"]
mod witnessed_history_fixture;
use witnessed_history_fixture::{Head, WitnessPolicy};

#[derive(Clone, Copy)]
struct Settings {
    signers: CommittedSetting,
    roster: CommittedSetting,
    head: CommittedSetting,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unavailable,
    WrongCheckpoint,
    StaleHead,
    StaleCandidate,
    MissingWitness,
    WrongMetadata,
    ComparisonDescriptor,
    ArtifactDigest,
    ArtifactEnvelope,
    RebuildMismatch,
    MissingRebuild,
    RebuildReleaseMismatch,
    BuilderPolicy,
    BuilderResult,
    RecoveryCheckpoint,
    RecoveryOwnerChanged,
    RecoveryOwnerClosed,
    RecoveryOwnerRetired,
    InstalledPredecessor,
    RecoveryChannel,
    RecoveryCandidate,
    WrongHead,
    WrongExtension,
    Config(ConfigError),
}

impl From<ConfigError> for Refusal {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

struct RecoveredFixture {
    config: ConfigurationService<3, 8>,
    checkpoint: ConfigurationCheckpoint,
    minimum_head_index: u64,
}

struct RetainedHead<'a> {
    head: Head,
    roster: &'a Roster,
    recovered: &'a RecoveredFixture,
    settings: Settings,
    head_record: ConfigValue,
}

impl RecoveredFixture {
    fn read(
        caps: &impl CapabilityAuthorizer,
        owner: Capability,
        bytes: &[u8],
        owner_checkpoint: Option<ConfigurationCheckpoint>,
        minimum_head_index: Option<core::num::NonZeroU64>,
    ) -> Result<Self, Refusal> {
        let (checkpoint, floor) = owner_checkpoint
            .zip(minimum_head_index)
            .ok_or(Refusal::Unavailable)?;
        if checkpoint.length != bytes.len() {
            return Err(Refusal::WrongCheckpoint);
        }
        let config =
            ConfigurationService::recover_checkpoint(caps, owner, bytes, checkpoint.digest)
                .map_err(|_| Refusal::WrongCheckpoint)?;
        Ok(Self {
            config,
            checkpoint,
            minimum_head_index: floor.get(),
        })
    }

    fn bind<'a>(
        &'a self,
        caps: &impl CapabilityAuthorizer,
        owner: Capability,
        settings: Settings,
        roles: &OnlineUpdateKeyRoles,
        pins: &'a Roster,
        claimed_prior: Head,
    ) -> Result<RetainedHead<'a>, Refusal> {
        let roster = select(
            &self.config,
            caps,
            owner,
            settings.signers,
            settings.roster,
            roles,
            pins,
        )?;
        let schema = &self.config.entry(settings.head.id)?.schema;
        if schema.object == self.config.entry(settings.signers.id)?.schema.object
            || schema.object == self.config.entry(settings.roster.id)?.schema.object
            || schema.constraint != (Constraint::Bytes { maximum_length: 64 })
        {
            return Err(ConfigError::InvalidSchema.into());
        }
        let record = self
            .config
            .read(caps, settings.head.read, settings.head.id)?;
        let value = record.value.ok_or(Refusal::Unavailable)?;
        if settings.head.revision == 0 || record.revision != settings.head.revision {
            return Err(ConfigError::RevisionConflict {
                current: record.revision,
            }
            .into());
        }
        if claimed_prior.index < self.minimum_head_index {
            return Err(Refusal::StaleHead);
        }
        if value != head_commitment(self.config.root, settings, roles, roster, claimed_prior)? {
            return Err(Refusal::WrongHead);
        }
        Ok(RetainedHead {
            head: claimed_prior,
            roster,
            recovered: self,
            settings,
            head_record: value,
        })
    }
}

/// A candidate checked under the same recovered Config snapshot that supplied
/// the retained head and roster. This fixture has no activation conversion.
struct WitnessReceiver<'a> {
    retained: RetainedHead<'a>,
    checked: CheckedOnlineStatement,
    policy: WitnessPolicy,
    association: [u8; 64],
}

/// Identity supplied by the caller after its independent metadata checks.
struct MetadataIdentity<'a> {
    channel: &'a [u8],
    release_digest: &'a [u8; 64],
    statement_digest: &'a [u8; 64],
}

#[derive(Clone, Copy)]
struct DetachedWitness<'a> {
    scope: &'a [u8; 64],
    head: Head,
    suffix: &'a [[u8; 64]],
    signatures: &'a [[u8; 64]; 2],
}

struct ReportedHead<'a> {
    scope: &'a [u8; 64],
    association: &'a [u8; 64],
    head: Head,
    suffix: &'a [[u8; 64]],
    signatures: &'a [[u8; 64]; 2],
}

/// Exact authenticated witness head for this recovered snapshot. This proof
/// describes eligibility only and carries no configuration or storage rights.
struct WitnessEligibility<'a> {
    head: Head,
    statement: &'a CheckedOnlineStatement,
    checkpoint: RecoveryCheckpointIdentity,
}

const CONFIG_PACKAGE: &str = "org.mrml.service.config";
const TIME_PACKAGE: &str = "org.mrml.service.time";
const REBUILD_VERSION: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ComparisonDescriptor<'a> {
    release_digest: [u8; 64],
    package: &'a [u8],
    version: u64,
    shipped_length: u64,
    sha512: [u8; 64],
    sha3: [u8; 64],
    kind: mrml_kernel::ArtifactKind,
}

impl ComparisonDescriptor<'_> {
    fn matches_shipment(&self, shipped: &[u8]) -> bool {
        shipped.len() as u64 == self.shipped_length
            && mrml_crypto::Sha512::digest(shipped) == self.sha512
            && Sha3_512::digest(shipped) == self.sha3
    }
}

struct RebuildPlan<'a> {
    descriptor: ComparisonDescriptor<'a>,
    eligibility: &'a WitnessEligibility<'a>,
}

/// Pins selected independently of the update response. The input digest
/// covers the complete pinned source, generated inputs, and tool identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PinnedBuild<'a> {
    inputs_sha3_512: [u8; 64],
    recipe_sha3_512: [u8; 64],
    target: &'a str,
    profile: &'a str,
}

/// Read-only contract for a future authenticated independent builder result.
/// The builder owner must bind this entire request to the length and digest
/// of the exact unsigned output it produced. A decoded boot BuildReceipt or
/// a local observation supplies declarations only and cannot satisfy it.
struct IndependentRebuildRequest<'a> {
    shipment: ComparisonDescriptor<'a>,
    statement_digest: [u8; 64],
    build: PinnedBuild<'a>,
}

impl IndependentRebuildRequest<'_> {
    /// Canonical unsigned fixture request. Only exact matching against an
    /// independently selected request is supported on import.
    fn encode(&self) -> Option<std::vec::Vec<u8>> {
        let mut bytes = std::vec::Vec::new();
        bytes.extend_from_slice(b"MRML-INDEPENDENT-REBUILD\0\x01");
        for digest in [
            &self.shipment.release_digest,
            &self.statement_digest,
            &self.shipment.sha512,
            &self.shipment.sha3,
            &self.build.inputs_sha3_512,
            &self.build.recipe_sha3_512,
        ] {
            bytes.extend_from_slice(digest);
        }
        bytes.extend_from_slice(&self.shipment.version.to_le_bytes());
        bytes.extend_from_slice(&self.shipment.shipped_length.to_le_bytes());
        bytes.push(self.shipment.kind as u8);
        for field in [
            self.shipment.package,
            self.build.target.as_bytes(),
            self.build.profile.as_bytes(),
        ] {
            if field.is_empty()
                || !field.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
            {
                return None;
            }
            bytes.push(u8::try_from(field.len()).ok()?);
            bytes.extend_from_slice(field);
        }
        Some(bytes)
    }

    fn matches_unsigned(&self, bytes: &[u8]) -> bool {
        self.encode().is_some_and(|expected| expected.as_slice() == bytes)
    }
}

impl<'a> WitnessEligibility<'a> {
    fn bind_rebuild<'b>(
        &'b self,
        release: &[u8],
        statement: &[u8],
        selected_package: &[u8],
        descriptor: ComparisonDescriptor<'b>,
    ) -> Result<RebuildPlan<'b>, Refusal> {
        if descriptor.release_digest != *self.statement.release_digest()
            || Sha3_512::digest(release) != descriptor.release_digest
            || Sha3_512::digest(statement) != *self.statement.statement_digest()
            || descriptor.package != selected_package
            || descriptor.version != REBUILD_VERSION
            || descriptor.kind != mrml_kernel::ArtifactKind::ServiceImage
        {
            return Err(Refusal::ComparisonDescriptor);
        }
        let parsed = mrml_package_format::UnverifiedUpdateStatement::parse(
            statement, self.statement.channel(), release, &self.statement.roles.release,
        ).map_err(|_| Refusal::ComparisonDescriptor)?;
        if !parsed.matches_artifact_descriptor(
            descriptor.package, descriptor.version, descriptor.shipped_length,
            &descriptor.sha512, &descriptor.sha3,
        ) {
            return Err(Refusal::ComparisonDescriptor);
        }
        Ok(RebuildPlan { descriptor, eligibility: self })
    }
}

/// Fixture-only result input. A real builder must authenticate this binding.
struct RebuildEvidence<'a> {
    release_digest: [u8; 64],
    payload: &'a [u8],
}

const BUILDER_RESULT: &[u8] = b"MRML-INDEPENDENT-REBUILD-RESULT\0\x01";

/// The existing Config owner must commit this scoped pin independently of
/// the result. The fixture has no installed policy source or issuer.
fn builder_policy_value(request: &[u8; 64], key: &[u8; 32]) -> Result<ConfigValue, ConfigError> {
    let mut digest = Sha3_512::new();
    digest.update(b"MRML fixture builder policy v1\0");
    digest.update(request);
    digest.update(key);
    ConfigValue::bytes(&digest.finalize())
}

/// Fixed-size transcript. The wire form appends one detached signature.
fn builder_result_body(request: &[u8; 64], payload: &[u8]) -> [u8; BUILDER_RESULT.len() + 200] {
    let mut body = [0; BUILDER_RESULT.len() + 200];
    let n = BUILDER_RESULT.len();
    body[..n].copy_from_slice(BUILDER_RESULT);
    body[n..n + 64].copy_from_slice(request);
    body[n + 64..n + 72].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    body[n + 72..n + 136].copy_from_slice(&mrml_crypto::Sha512::digest(payload));
    body[n + 136..].copy_from_slice(&Sha3_512::digest(payload));
    body
}

struct FixtureBuilderPolicy<'a> {
    config: &'a ConfigurationService<1, 8>,
    owner: Capability,
    setting: CommittedSetting,
    key: &'a [u8; 32],
}

impl IndependentRebuildRequest<'_> {
    fn verify_builder_result<'a>(
        &self,
        policy: Option<FixtureBuilderPolicy<'_>>,
        caps: &impl CapabilityAuthorizer,
        result: &[u8],
        payload: &'a [u8],
    ) -> Result<RebuildEvidence<'a>, Refusal> {
        let policy = policy.ok_or(Refusal::BuilderPolicy)?;
        let request = Sha3_512::digest(&self.encode().ok_or(Refusal::BuilderResult)?);
        ConfigurationService::<1, 8>::authorize(caps, policy.owner, Rights::CONTROL, policy.config.root)
            .map_err(|_| Refusal::BuilderPolicy)?;
        let selected = policy.config.read(caps, policy.setting.read, policy.setting.id)
            .map_err(|_| Refusal::BuilderPolicy)?;
        if policy.setting.revision == 0
            || selected.revision != policy.setting.revision
            || selected.value != Some(builder_policy_value(&request, policy.key)?)
        {
            return Err(Refusal::BuilderPolicy);
        }
        let (body, sig) = result.split_last_chunk::<64>().ok_or(Refusal::BuilderResult)?;
        if body.len() != BUILDER_RESULT.len() + 200
            || payload.is_empty()
            || payload.len() > mrml_kernel::MAX_SERVICE_IMAGE_BYTES as usize
            || body != builder_result_body(&request, payload)
            || !mrml_crypto::ed25519_verify(policy.key, body, sig)
        {
            return Err(Refusal::BuilderResult);
        }
        Ok(RebuildEvidence { release_digest: self.shipment.release_digest, payload })
    }
}

impl RebuildPlan<'_> {
    fn independent_request<'a>(&'a self, build: PinnedBuild<'a>) -> IndependentRebuildRequest<'a> {
        IndependentRebuildRequest {
            shipment: self.descriptor,
            statement_digest: *self.eligibility.statement.statement_digest(),
            build,
        }
    }

    fn compare(&self, shipped: &[u8], rebuilt: Option<RebuildEvidence<'_>>, root: &mrml_kernel::TrustRoot)
        -> Result<RebuiltCandidate<'_>, Refusal> {
        let descriptor = &self.descriptor;
        if !descriptor.matches_shipment(shipped) {
            return Err(Refusal::ArtifactDigest);
        }
        let container = mrml_kernel::SignedArtifact::decode(shipped)
            .map_err(|_| Refusal::ArtifactEnvelope)?;
        container.verify_executable(root, descriptor.kind).map_err(|_| Refusal::ArtifactEnvelope)?;
        if container.version() != descriptor.version {
            return Err(Refusal::ArtifactEnvelope);
        }
        let rebuilt = rebuilt.ok_or(Refusal::MissingRebuild)?;
        if rebuilt.release_digest != descriptor.release_digest {
            return Err(Refusal::RebuildReleaseMismatch);
        }
        if container.payload() != rebuilt.payload {
            return Err(Refusal::RebuildMismatch);
        }
        Ok(RebuiltCandidate { descriptor: *descriptor, eligibility: self.eligibility })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RecoveryCheckpointIdentity {
    digest: [u8; CONFIG_CHECKPOINT_DIGEST_BYTES],
    generation: u64,
}

impl RecoveredFixture {
    fn checkpoint_identity(&self) -> RecoveryCheckpointIdentity {
        RecoveryCheckpointIdentity {
            digest: self.checkpoint.digest,
            generation: self.config.revision(),
        }
    }
}

#[derive(Clone, Copy)]
struct RecoverySnapshot<'a> {
    installed: mrml_package_format::ActivatedSystemRelease,
    channel: &'a [u8],
}

struct RebuiltCandidate<'a> {
    descriptor: ComparisonDescriptor<'a>,
    eligibility: &'a WitnessEligibility<'a>,
}

#[derive(Clone, Copy)]
enum RecoveryOwnerState<'a> {
    Open { incarnation: u64, recovered: &'a RecoveredFixture },
    Closed,
    Retired,
}

/// Device-free stand-in for the independently managed recovery owner. Its
/// incarnation changes even when a reload recovers the same checkpoint bytes.
struct RecoveryOwner<'a> {
    state: core::cell::Cell<RecoveryOwnerState<'a>>,
    control: Capability,
    read: Capability,
}

impl<'a> RecoveryOwner<'a> {
    fn new(recovered: &'a RecoveredFixture, control: Capability, read: Capability) -> Self {
        Self {
            state: core::cell::Cell::new(RecoveryOwnerState::Open { incarnation: 1, recovered }),
            control,
            read,
        }
    }

    fn current(&self) -> Result<(u64, &'a RecoveredFixture), Refusal> {
        match self.state.get() {
            RecoveryOwnerState::Open { incarnation, recovered } => Ok((incarnation, recovered)),
            RecoveryOwnerState::Closed => Err(Refusal::RecoveryOwnerClosed),
            RecoveryOwnerState::Retired => Err(Refusal::RecoveryOwnerRetired),
        }
    }

    fn reload(&self, recovered: &'a RecoveredFixture) -> Result<(), Refusal> {
        let (incarnation, _) = self.current()?;
        let Some(incarnation) = incarnation.checked_add(1) else {
            self.state.set(RecoveryOwnerState::Retired);
            return Err(Refusal::RecoveryOwnerRetired);
        };
        self.state.set(RecoveryOwnerState::Open { incarnation, recovered });
        Ok(())
    }
}

/// Successful comparison is only a verdict. Durable owner-mediated comparison
/// and publication would need their own serialized transaction.
struct RecoveryComparison<'a> {
    owner: &'a RecoveryOwner<'a>,
    incarnation: u64,
    expected: RecoverySnapshot<'a>,
    candidate: &'a RebuiltCandidate<'a>,
}

impl<'a> RebuiltCandidate<'a> {
    fn prepare<'b>(
        &'b self, owner: &'b RecoveryOwner<'b>, expected: RecoverySnapshot<'b>,
    ) -> Result<RecoveryComparison<'b>, Refusal> {
        let (incarnation, recovered) = owner.current()?;
        if recovered.checkpoint_identity() != self.eligibility.checkpoint {
            return Err(Refusal::RecoveryCheckpoint);
        }
        if expected.channel != self.eligibility.statement.channel() {
            return Err(Refusal::RecoveryChannel);
        }
        Ok(RecoveryComparison { owner, incarnation, expected, candidate: self })
    }
}

impl RecoveryComparison<'_> {
    fn compare_current(
        &self,
        caps: &impl CapabilityAuthorizer,
        current: RecoverySnapshot<'_>,
        witnessed_head: Head,
        release: &[u8],
        statement: &[u8],
        shipped: &[u8],
    ) -> Result<(), Refusal> {
        let (incarnation, recovered) = self.owner.current()?;
        let eligibility = self.candidate.eligibility;
        if recovered.checkpoint_identity() != eligibility.checkpoint {
            return Err(Refusal::RecoveryCheckpoint);
        }
        if incarnation != self.incarnation {
            return Err(Refusal::RecoveryOwnerChanged);
        }
        recovered.config.recheck_statement_policy(
            caps, self.owner.control, self.owner.read, eligibility.statement,
        )?;
        if current.installed != self.expected.installed {
            return Err(Refusal::InstalledPredecessor);
        }
        if current.channel != self.expected.channel {
            return Err(Refusal::RecoveryChannel);
        }
        let descriptor = &self.candidate.descriptor;
        if witnessed_head != eligibility.head
            || Sha3_512::digest(release) != descriptor.release_digest
            || Sha3_512::digest(statement) != *eligibility.statement.statement_digest()
        {
            return Err(Refusal::RecoveryCandidate);
        }
        if !descriptor.matches_shipment(shipped) {
            return Err(Refusal::ArtifactDigest);
        }
        Ok(())
    }
}

impl<'a> WitnessReceiver<'a> {
    fn new(
        retained: RetainedHead<'a>,
        caps: &impl CapabilityAuthorizer,
        owner: Capability,
        roles: OnlineUpdateKeyRoles,
        key: &[u8; 32],
        release: &[u8],
        statement: &[u8],
        signature: &[u8; 64],
    ) -> Result<Self, Refusal> {
        let recovered = retained.recovered;
        let settings = retained.settings;
        // The supplied roles must also be the ones committed with the roster.
        retained.roster.require_independence(&roles)?;
        let checked = recovered.config.verify_online_statement(
            caps, owner, settings.signers.read, settings.signers.id,
            settings.signers.revision, roles, key, release, statement, signature,
        )?;
        let mut scope = Sha3_512::new();
        scope.update(b"MRML offline fixture joint witness scope v1\0");
        scope.update(PURPOSE);
        scope.update(checked.channel());
        scope.update(checked.release_digest());
        let scope = scope.finalize();
        // Local pairing only. No owner checkpoint or floor is sent to witnesses.
        let mut association = Sha3_512::new();
        association.update(b"MRML offline fixture local witness association v1\0");
        association.update(&scope);
        association.update(&recovered.checkpoint.digest);
        association.update(retained.head_record.as_bytes());
        association.update(&settings.head.revision.to_be_bytes());
        association.update(&recovered.minimum_head_index.to_be_bytes());
        association.update(checked.statement_digest());
        let policy = WitnessPolicy {
            scope,
            statement_key: *key,
            witness_keys: retained.roster.0,
        };
        Ok(Self { retained, checked, policy, association: association.finalize() })
    }

    fn check_detached_witness(
        &self,
        metadata: MetadataIdentity<'_>,
        witness: Option<DetachedWitness<'_>>,
    ) -> Result<WitnessEligibility<'_>, Refusal> {
        if metadata.channel != self.checked.channel()
            || metadata.release_digest != self.checked.release_digest()
            || metadata.statement_digest != self.checked.statement_digest()
        {
            return Err(Refusal::WrongMetadata);
        }
        let witness = witness.ok_or(Refusal::MissingWitness)?;
        self.check_reported_head(ReportedHead {
            scope: witness.scope,
            association: &self.association,
            head: witness.head,
            suffix: witness.suffix,
            signatures: witness.signatures,
        })
    }

    fn check_reported_head(&self, reported: ReportedHead<'_>) -> Result<WitnessEligibility<'_>, Refusal> {
        if reported.scope != &self.policy.scope || reported.association != &self.association {
            return Err(Refusal::WrongExtension);
        }
        // The witness index counts entries in this scope. The online
        // statement's release generation and the origin URL are separate.
        if reported.head.index <= self.retained.head.index {
            return Err(Refusal::StaleCandidate);
        }
        let head = self.receive(reported.association, reported.suffix, reported.signatures)?;
        if head != reported.head {
            return Err(Refusal::WrongHead);
        }
        Ok(WitnessEligibility {
            head,
            statement: &self.checked,
            checkpoint: self.retained.recovered.checkpoint_identity(),
        })
    }

    fn receive(
        &self,
        association: &[u8; 64],
        suffix: &[[u8; 64]],
        signatures: &[[u8; 64]; 2],
    ) -> Result<Head, Refusal> {
        if association != &self.association {
            return Err(Refusal::WrongExtension);
        }
        self.policy.verify_extension(
            self.retained.head, suffix, self.checked.statement_digest(), signatures,
        ).ok_or(Refusal::WrongExtension)
    }
}

fn head_commitment(
    owner: ObjectId,
    settings: Settings,
    roles: &OnlineUpdateKeyRoles,
    roster: &Roster,
    head: Head,
) -> Result<ConfigValue, ConfigError> {
    let mut hash = Sha3_512::new();
    hash.update(b"MRML offline fixture retained witness head v1\0");
    hash.update(&owner.0.to_be_bytes());
    hash.update(&settings.signers.id.get().to_be_bytes());
    hash.update(&settings.signers.revision.to_be_bytes());
    hash.update(&settings.roster.id.get().to_be_bytes());
    hash.update(&settings.roster.revision.to_be_bytes());
    hash.update(&settings.head.id.get().to_be_bytes());
    hash.update(roster.value(roles)?.as_bytes());
    hash.update(&head.index.to_be_bytes());
    hash.update(&head.digest);
    ConfigValue::bytes(&hash.finalize())
}

#[test]
fn exact_owner_checkpoint_binds_roster_and_retained_head() {
    check_owner_checkpoint(None);
}

#[test]
fn retained_reader_keeps_its_history_after_owner_checkpoint_advances() {
    use crate::online_update_policy::{OfflineStatementIdentity, OfflineStatementInput};
    use crate::tests::offline_metadata_diagnostic::ReportBytes;
    use core::num::NonZeroU64;
    use mrml_crypto::{ed25519_public, ed25519_sign};

    let root = ObjectId(800);
    let ids = [1, 2, 3].map(|id| SettingId::new(id).unwrap());
    let objects = [801, 802, 803].map(ObjectId);
    let schemas =
        core::array::from_fn::<_, 3, _>(|i| SettingSchema::bytes(ids[i], objects[i], 64).unwrap());
    let mut config = ConfigurationService::<3, 8>::new(root, &schemas).unwrap();
    let mut caps = CapabilitySpace::<8>::new();
    let control = caps.insert(root, Rights::CONTROL).unwrap();
    let root_read = caps.insert(root, Rights::READ).unwrap();
    let reads = objects.map(|object| caps.insert(object, Rights::READ).unwrap());
    let writes = objects.map(|object| caps.insert(object, Rights::WRITE).unwrap());

    let (encoded, length, signer, _) = crate::tests::configuration_release_records();
    let release = &encoded[..length];
    let statement = crate::tests::configuration_online_statement(release);
    let statement_seed = [0x42; 32];
    let key = ed25519_public(&statement_seed);
    let signature = ed25519_sign(&statement_seed, &statement);
    let roles = || OnlineUpdateKeyRoles::new(signer, Sha3_512::digest(&key)).unwrap();
    let mut initial = ConfigTransaction::<1>::new(config.revision());
    initial
        .push(ConfigUpdate::new(
            ids[0],
            writes[0],
            roles().policy_value().unwrap(),
        ))
        .unwrap();
    let signer_revision = config.commit(&caps, control, &initial).unwrap();
    let setting = |index: usize, revision| CommittedSetting {
        id: ids[index],
        read: reads[index],
        revision,
    };

    let mut first_seeds = [[0x31; 32], [0x32; 32]];
    first_seeds.sort_unstable_by_key(ed25519_public);
    let mut second_seeds = [[0x31; 32], [0x34; 32]];
    second_seeds.sort_unstable_by_key(ed25519_public);
    let first_roster =
        Roster::new(first_seeds.map(|seed| ed25519_public(&seed)), &roles()).unwrap();
    let second_roster =
        Roster::new(second_seeds.map(|seed| ed25519_public(&seed)), &roles()).unwrap();
    assert_ne!(first_roster, second_roster);

    let commit_checkpoint =
        |config: &mut ConfigurationService<3, 8>, roster: &Roster, head: Head| {
            let next_revision = config.revision().checked_add(1).unwrap();
            let settings = Settings {
                signers: setting(0, signer_revision),
                roster: setting(1, next_revision),
                head: setting(2, next_revision),
            };
            let mut transaction = ConfigTransaction::<2>::new(config.revision());
            transaction
                .push(ConfigUpdate::new(
                    ids[1],
                    writes[1],
                    roster.value(&roles()).unwrap(),
                ))
                .unwrap();
            let value = head_commitment(root, settings, &roles(), roster, head).unwrap();
            transaction
                .push(ConfigUpdate::new(ids[2], writes[2], value))
                .unwrap();
            assert_eq!(
                config.commit(&caps, control, &transaction),
                Ok(next_revision)
            );
            let mut bytes = [0; 1024];
            let checkpoint = config
                .export_checkpoint(&caps, root_read, &mut bytes)
                .unwrap();
            let recovered = RecoveredFixture::read(
                &caps,
                control,
                &bytes[..checkpoint.length],
                Some(checkpoint),
                NonZeroU64::new(head.index),
            )
            .unwrap();
            (recovered, settings, checkpoint, bytes)
        };

    let first_head = Head {
        index: 19,
        digest: Sha3_512::digest(b"retained fixture history"),
    };
    let (first, first_settings, ..) = commit_checkpoint(&mut config, &first_roster, first_head);
    let owner = RecoveryOwner::new(&first, control, reads[0]);
    let (first_incarnation, snapshot) = owner.current().unwrap();
    let receipt = snapshot
        .bind(
            &caps,
            control,
            first_settings,
            &roles(),
            &first_roster,
            first_head,
        )
        .unwrap();
    let earlier = WitnessReceiver::new(
        receipt,
        &caps,
        control,
        roles(),
        &key,
        release,
        &statement,
        &signature,
    )
    .unwrap();

    let integrity = snapshot
        .config
        .observe_offline_statement(
            &caps,
            control,
            first_settings.signers.read,
            OfflineStatementInput::Checked {
                evidence: &earlier.checked,
                expected: OfflineStatementIdentity {
                    statement_digest: Sha3_512::digest(&statement),
                    release_digest: Sha3_512::digest(release),
                    config_revision: signer_revision,
                },
            },
        )
        .unwrap();
    let saved = ReportBytes::from_observation(integrity);
    let saved_bytes = *saved.as_bytes();

    let suffix = [*earlier.checked.statement_digest()];
    let second_head =
        witnessed_history_fixture::append(&earlier.policy.scope, first_head, &suffix).unwrap();
    let message = witnessed_history_fixture::witness_message(&earlier.policy.scope, second_head);
    let signatures = first_seeds.map(|seed| ed25519_sign(&seed, &message));
    assert_eq!(
        earlier.receive(&earlier.association, &suffix, &signatures),
        Ok(second_head)
    );

    let (second, second_settings, checkpoint, checkpoint_bytes) =
        commit_checkpoint(&mut config, &second_roster, second_head);
    // The same valid successor is unavailable without the separate floor.
    assert!(matches!(
        RecoveredFixture::read(
            &caps,
            control,
            &checkpoint_bytes[..checkpoint.length],
            Some(checkpoint),
            None,
        ),
        Err(Refusal::Unavailable)
    ));
    owner.reload(&second).unwrap();
    let (incarnation, snapshot) = owner.current().unwrap();
    assert!(incarnation > first_incarnation);
    let receipt = snapshot
        .bind(
            &caps,
            control,
            second_settings,
            &roles(),
            &second_roster,
            second_head,
        )
        .unwrap();
    let fresh = WitnessReceiver::new(
        receipt,
        &caps,
        control,
        roles(),
        &key,
        release,
        &statement,
        &signature,
    )
    .unwrap();

    let historical = earlier.retained.recovered.checkpoint_identity();
    let current = snapshot.checkpoint_identity();
    assert!(current.generation > historical.generation);
    assert_ne!(current.digest, historical.digest);
    assert_eq!(fresh.checked.setting_revision(), signer_revision);
    assert_ne!(current.generation, signer_revision);
    assert_eq!(saved.as_bytes(), &saved_bytes);
    assert_eq!(
        saved.read(Some(earlier.checked.validity_interval())),
        Ok((
            "Integrity: verified",
            "Freshness: statement interval not evaluated",
            Some(signer_revision),
        ))
    );
    assert_eq!(earlier.retained.head, first_head);
    assert_eq!(earlier.policy.witness_keys, first_roster.0);
    assert_eq!(fresh.retained.head, second_head);
    assert_eq!(fresh.policy.witness_keys, second_roster.0);
    assert_ne!(earlier.association, fresh.association);
    assert!(matches!(
        snapshot.bind(
            &caps,
            control,
            second_settings,
            &roles(),
            &second_roster,
            first_head
        ),
        Err(Refusal::StaleHead)
    ));
    assert!(matches!(
        snapshot.bind(
            &caps,
            control,
            second_settings,
            &roles(),
            &first_roster,
            second_head
        ),
        Err(Refusal::Config(ConfigError::InvalidValue))
    ));
}

#[test]
#[ignore = "requires the pinned independently built unsigned time-service pair"]
fn witnessed_time_service_binds_the_exact_independent_rebuild() {
    extern crate std;
    use std::io::Read;

    let input = std::path::PathBuf::from(
        std::env::var_os("MRML_WITNESSED_REBUILD_FIXTURE").expect("time-service fixture directory"),
    );
    let read = |name: &str| {
        let mut buf = std::vec::Vec::new();
        std::fs::File::open(input.join(name)).unwrap().take(3073).read_to_end(&mut buf).unwrap();
        assert_eq!(buf.len(), 3072);
        // Full-file digests recorded in signed evidence b11923ec.
        assert_eq!(mrml_crypto::Sha512::digest(&buf), [0xcf, 0x5f, 0xc2, 0x6e, 0x0d, 0x26, 0xf3, 0x0b, 0x2a, 0xb1, 0x67, 0xd0, 0xe6, 0xc0, 0x0e, 0x81, 0xe8, 0x3d, 0xf1, 0xa7, 0xbe, 0xdd, 0x1d, 0xbf, 0xe0, 0xc6, 0x6c, 0x2b, 0xf9, 0xf7, 0x01, 0x26, 0x85, 0x74, 0x6b, 0x39, 0x83, 0xd3, 0x51, 0x42, 0xfd, 0x80, 0xc9, 0x7b, 0x65, 0x82, 0x25, 0x7c, 0xc2, 0x1a, 0x1a, 0x7e, 0x44, 0x41, 0xe2, 0xce, 0xd2, 0xe1, 0x52, 0x16, 0xa6, 0xa5, 0x91, 0x1c]);
        assert_eq!(Sha3_512::digest(&buf), [0x4d, 0xce, 0x85, 0x85, 0xc2, 0x5f, 0xea, 0x6d, 0x39, 0x95, 0x7d, 0x3a, 0x21, 0x5a, 0xdf, 0xa6, 0xd9, 0xa9, 0xd3, 0xdf, 0x2c, 0x83, 0x3b, 0xae, 0xdd, 0x52, 0x35, 0xe1, 0xe8, 0x90, 0x9c, 0xb8, 0xfd, 0xcc, 0x14, 0x35, 0xce, 0xab, 0x03, 0x58, 0xf6, 0x7b, 0xe2, 0xf0, 0xed, 0x0d, 0xd5, 0x57, 0xa4, 0x0e, 0xdb, 0xd1, 0xb7, 0x72, 0x49, 0x6e, 0x9c, 0x9c, 0xf7, 0x65, 0x13, 0x8c, 0x4d, 0x41]);
        buf
    };
    let shipped = read("shipped.efi");
    let rebuilt = read("rebuilt.efi");
    check_owner_checkpoint(Some((&shipped, &rebuilt)));
}

fn check_owner_checkpoint(independent: Option<(&[u8], &[u8])>) {
    extern crate std;
    use core::num::NonZeroU64;
    use mrml_crypto::{ed25519_public, ed25519_sign};

    let root = ObjectId(800);
    let ids = [1, 2, 3].map(|id| SettingId::new(id).unwrap());
    let objects = [801, 802, 803].map(ObjectId);
    let schemas =
        core::array::from_fn::<_, 3, _>(|i| SettingSchema::bytes(ids[i], objects[i], 64).unwrap());
    let mut config = ConfigurationService::<3, 8>::new(root, &schemas).unwrap();
    let mut caps = CapabilitySpace::<9>::new();
    let control = caps.insert(root, Rights::CONTROL).unwrap();
    let root_read = caps.insert(root, Rights::READ).unwrap();
    let reads = objects.map(|object| caps.insert(object, Rights::READ).unwrap());
    let writes = objects.map(|object| caps.insert(object, Rights::WRITE).unwrap());
    use crate::hosted_recovery_probe::tests::{
        recovery_service_image_fixture, signed_recovery_payload_fixture,
    };
    use mrml_crypto::Sha512;

    let synthetic = recovery_service_image_fixture(0x71);
    let (package, interface, image_seed, release_seed) = if independent.is_some() {
        (TIME_PACKAGE, "org.mrml.interface.time.status", 0xa1, 0xa2)
    } else {
        (CONFIG_PACKAGE, "org.mrml.interface.config", 0x71, 0x68)
    };
    let (original, rebuilt) = independent.unwrap_or((&synthetic, &synthetic));
    let (shipped, artifact_root) = signed_recovery_payload_fixture(
        image_seed, mrml_kernel::ArtifactKind::ServiceImage, original,
    );
    let sha512 = Sha512::digest(&shipped);
    let sha3 = Sha3_512::digest(&shipped);
    let (default_release, length, default_key, candidate_identity) =
        crate::tests::configuration_release_with_artifact(package, interface, sha3, REBUILD_VERSION, release_seed);
    let shared = if independent.is_none() {
        std::env::var_os("MRML_JOINED_WITNESS_FIXTURE").map(std::path::PathBuf::from)
    } else {
        None
    };
    let read_public = |name: &str, bound: usize| {
        use std::io::Read;
        let file = std::fs::File::open(shared.as_ref().unwrap().join(name)).unwrap();
        let mut bytes = std::vec::Vec::new();
        file.take(bound as u64 + 1).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() <= bound);
        bytes
    };
    let imported = shared.as_ref().map(|_| read_public("release.bin", mrml_package_format::MAX_SYSTEM_RELEASE_BYTES));
    let release = imported.as_deref().unwrap_or(&default_release[..length]);
    let release_key_id = if shared.is_some() {
        // Independent development fixture key selection, never selected by the input file.
        let private = [0x5a; mrml_crypto::LAMPORT_PRIVATE_KEY_BYTES];
        let mut public = [0; mrml_crypto::LAMPORT_PUBLIC_KEY_BYTES];
        mrml_crypto::lamport_public_key(&private, &mut public).unwrap();
        Sha3_512::digest(&public)
    } else { default_key };
    let statement_seed = [0x42; 32];
    let statement_key = ed25519_public(&statement_seed);
    let make_roles = || OnlineUpdateKeyRoles::new(release_key_id, Sha3_512::digest(&statement_key)).unwrap();
    let roles = make_roles();
    let mut witness_seeds = [[0x31; 32], [0x32; 32]];
    witness_seeds.sort_unstable_by_key(ed25519_public);
    let roster = Roster::new(witness_seeds.map(|seed| ed25519_public(&seed)), &roles).unwrap();

    let mut tx = ConfigTransaction::<2>::new(config.revision());
    tx.push(ConfigUpdate::new(
        ids[0],
        writes[0],
        roles.policy_value().unwrap(),
    ))
    .unwrap();
    tx.push(ConfigUpdate::new(
        ids[1],
        writes[1],
        roster.value(&roles).unwrap(),
    ))
    .unwrap();
    let policy_revision = config.commit(&caps, control, &tx).unwrap();
    let setting = |i: usize| CommittedSetting {
        id: ids[i],
        read: reads[i],
        revision: policy_revision,
    };
    let mut settings = Settings {
        signers: setting(0),
        roster: setting(1),
        head: setting(2),
    };

    let mut old_bytes = [0; 1024];
    let old = config
        .export_checkpoint(&caps, root_read, &mut old_bytes)
        .unwrap();
    let old_bytes = &old_bytes[..old.length];
    let prior = Head {
        index: 19,
        digest: Sha3_512::digest(b"retained fixture history"),
    };
    let candidate = Head {
        index: 20,
        digest: Sha3_512::digest(b"candidate fixture history"),
    };
    let floor = NonZeroU64::new(prior.index);

    let mut tx = ConfigTransaction::<1>::new(config.revision());
    let value = head_commitment(root, settings, &roles, &roster, prior).unwrap();
    tx.push(ConfigUpdate::new(ids[2], writes[2], value))
        .unwrap();
    settings.head.revision = config.commit(&caps, control, &tx).unwrap();
    let mut current_bytes = [0; 1024];
    let current = config
        .export_checkpoint(&caps, root_read, &mut current_bytes)
        .unwrap();
    let current_bytes = &current_bytes[..current.length];

    let read =
        |bytes, checkpoint, floor| RecoveredFixture::read(&caps, control, bytes, checkpoint, floor);
    assert!(matches!(
        read(current_bytes, None, floor),
        Err(Refusal::Unavailable)
    ));
    assert!(matches!(
        read(current_bytes, Some(current), None),
        Err(Refusal::Unavailable)
    ));
    assert!(matches!(
        read(old_bytes, Some(current), floor),
        Err(Refusal::WrongCheckpoint)
    ));
    let unbound = read(old_bytes, Some(old), floor).unwrap();
    assert!(matches!(
        unbound.bind(&caps, control, settings, &roles, &roster, prior),
        Err(Refusal::Unavailable)
    ));

    let recovered = read(current_bytes, Some(current), floor).unwrap();
    let bind = |head| recovered.bind(&caps, control, settings, &roles, &roster, head);
    let receipt = bind(prior).unwrap();
    assert_eq!(receipt.head, prior);
    assert_eq!(receipt.roster, &roster);
    assert!(matches!(
        bind(Head { index: 18, ..prior }),
        Err(Refusal::StaleHead)
    ));
    assert!(matches!(
        bind(Head {
            digest: candidate.digest,
            ..prior
        }),
        Err(Refusal::WrongHead)
    ));
    assert!(matches!(bind(candidate), Err(Refusal::WrongHead)));
    let wrong_read = Settings {
        head: CommittedSetting {
            read: reads[1],
            ..settings.head
        },
        ..settings
    };
    assert!(matches!(
        recovered.bind(&caps, control, wrong_read, &roles, &roster, prior),
        Err(Refusal::Config(_))
    ));
    let stale_revision = Settings {
        head: CommittedSetting { revision: settings.head.revision - 1, ..settings.head },
        ..settings
    };
    assert!(matches!(
        recovered.bind(&caps, control, stale_revision, &roles, &roster, prior),
        Err(Refusal::Config(ConfigError::RevisionConflict { .. }))
    ));

    let (statement, signed) = if shared.is_some() {
        let body = read_public("fresh.bin", 106000);
        let (signature, statement) = body.split_first_chunk::<64>().unwrap();
        (statement.to_vec(), *signature)
    } else {
        let statement = crate::tests::configuration_online_artifact(
            release, package.as_bytes(), REBUILD_VERSION, shipped.len() as u64, sha512, sha3,
        );
        let signed = ed25519_sign(&statement_seed, &statement);
        (statement, signed)
    };
    let selected = |retained, bytes: &[u8], signature: &[u8; 64]| {
        WitnessReceiver::new(retained, &caps, control, make_roles(), &statement_key, release, bytes, signature)
    };
    // Use the same read-only intake as the service without linking its hosted transport.
    let endpoint = ObjectId(0x8110);
    let intake = TorMetadataService::new(endpoint);
    let mut transport_caps = CapabilitySpace::<1>::new();
    let endpoint_read = transport_caps.insert(endpoint, Rights::READ).unwrap();
    let frame = |bytes: &[u8], signature: &[u8; 64]| {
        let mut framed = std::format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len() + 64).into_bytes();
        framed.extend(signature);
        framed.extend(bytes);
        framed
    };
    let expected_frame = frame(&statement, &signed);
    let body = intake.parse_release_response(&transport_caps, endpoint_read, &expected_frame).unwrap();
    let (wire_signature, wire_statement) = body.split_first_chunk::<64>().unwrap();

    let mut other_channel = statement.clone();
    let channel_start = mrml_package_format::ONLINE_STATEMENT_PREFIX.len() + 1;
    other_channel[channel_start..channel_start + 6].copy_from_slice(b"canary");
    let other_frame = frame(&other_channel, &ed25519_sign(&statement_seed, &other_channel));
    let other_body = intake.parse_release_response(&transport_caps, endpoint_read, &other_frame).unwrap();
    let (other_signature, other_statement) = other_body.split_first_chunk::<64>().unwrap();
    assert!(matches!(
        selected(bind(prior).unwrap(), other_statement, other_signature),
        Err(Refusal::Config(ConfigError::InvalidValue))
    ));
    let unauthorized_signature = ed25519_sign(&witness_seeds[0], &statement);
    assert!(matches!(
        selected(bind(prior).unwrap(), &statement, &unauthorized_signature),
        Err(Refusal::Config(ConfigError::InvalidValue))
    ));
    let receiver = selected(receipt, wire_statement, wire_signature).unwrap();
    let suffix = [*receiver.checked.statement_digest()];
    let next = witnessed_history_fixture::append(&receiver.policy.scope, prior, &suffix).unwrap();
    let message = witnessed_history_fixture::witness_message(&receiver.policy.scope, next);
    let signatures = witness_seeds.map(|seed| ed25519_sign(&seed, &message));
    assert_eq!(receiver.receive(&receiver.association, &suffix, &signatures), Ok(next));

    let claim = |head, scope, signatures| ReportedHead {
        scope, association: &receiver.association, head, suffix: &suffix, signatures,
    };
    let eligible = receiver.check_reported_head(claim(next, &receiver.policy.scope, &signatures)).unwrap();
    assert_eq!(eligible.head, next);
    assert_eq!(eligible.statement.statement_digest(), &suffix[0]);

    let older = Head { index: prior.index - 1, ..prior };
    let older_message = witnessed_history_fixture::witness_message(&receiver.policy.scope, older);
    let older_signatures = witness_seeds.map(|seed| ed25519_sign(&seed, &older_message));
    assert!(matches!(
        receiver.check_reported_head(claim(older, &receiver.policy.scope, &older_signatures)),
        Err(Refusal::StaleCandidate)
    ));
    assert!(matches!(
        receiver.check_reported_head(claim(prior, &receiver.policy.scope, &signatures)),
        Err(Refusal::StaleCandidate)
    ));
    let other_namespace = Sha3_512::digest(b"another fixture history namespace");
    let wrong_message = witnessed_history_fixture::witness_message(&other_namespace, next);
    let wrong_signatures = witness_seeds.map(|seed| ed25519_sign(&seed, &wrong_message));
    assert!(matches!(
        receiver.check_reported_head(claim(next, &other_namespace, &wrong_signatures)),
        Err(Refusal::WrongExtension)
    ));
    assert!(matches!(
        receiver.check_reported_head(claim(next, &receiver.policy.scope, &wrong_signatures)),
        Err(Refusal::WrongExtension)
    ));
    assert!(matches!(
        receiver.check_reported_head(claim(
            Head { index: next.index + 1, ..next }, &receiver.policy.scope, &signatures,
        )),
        Err(Refusal::WrongHead)
    ));

    let metadata = || MetadataIdentity {
        channel: receiver.checked.channel(),
        release_digest: receiver.checked.release_digest(),
        statement_digest: receiver.checked.statement_digest(),
    };
    let detached = DetachedWitness {
        scope: &receiver.policy.scope, head: next, suffix: &suffix, signatures: &signatures,
    };
    let checked = receiver.check_detached_witness(metadata(), Some(detached)).unwrap();
    assert_eq!(checked.head, next);
    let descriptor = ComparisonDescriptor {
        release_digest: Sha3_512::digest(release),
        package: package.as_bytes(),
        version: REBUILD_VERSION,
        shipped_length: shipped.len() as u64,
        sha512,
        sha3,
        kind: mrml_kernel::ArtifactKind::ServiceImage,
    };
    if shared.is_none() {
        let plan = checked.bind_rebuild(release, &statement, package.as_bytes(), descriptor).unwrap();
        let build = PinnedBuild {
            inputs_sha3_512: [0x61; 64],
            recipe_sha3_512: [0x62; 64],
            target: "x86_64-unknown-uefi",
            profile: "release",
        };
        let request = plan.independent_request(build);
        assert_eq!(request.shipment, descriptor);
        assert_eq!(request.statement_digest, Sha3_512::digest(&statement));
        assert_eq!(request.build, build);
        let unsigned = request.encode().unwrap();
        let unsigned = unsigned.as_slice();
        assert!(request.matches_unsigned(unsigned));
        assert!(!request.matches_unsigned(&unsigned[..unsigned.len() - 1]));
        for changed in [
            plan.independent_request(PinnedBuild { inputs_sha3_512: [0x63; 64], ..build }),
            plan.independent_request(PinnedBuild { recipe_sha3_512: [0x64; 64], ..build }),
            plan.independent_request(PinnedBuild { target: "other-target", ..build }),
            plan.independent_request(PinnedBuild { profile: "debug", ..build }),
            IndependentRebuildRequest {
                shipment: ComparisonDescriptor { release_digest: [0x65; 64], ..descriptor },
                ..plan.independent_request(build)
            },
        ] {
            assert!(!changed.matches_unsigned(unsigned));
        }
        let changed_statement = IndependentRebuildRequest {
            statement_digest: Sha3_512::digest(b"different update statement"),
            ..plan.independent_request(build)
        };
        assert!(!changed_statement.matches_unsigned(unsigned));
        for shipment in [
            ComparisonDescriptor { package: b"org.mrml.service.other", ..descriptor },
            ComparisonDescriptor { version: descriptor.version + 1, ..descriptor },
            ComparisonDescriptor { shipped_length: descriptor.shipped_length + 1, ..descriptor },
            ComparisonDescriptor { sha512: [0x66; 64], ..descriptor },
            ComparisonDescriptor { sha3: [0x67; 64], ..descriptor },
            ComparisonDescriptor { kind: mrml_kernel::ArtifactKind::Kernel, ..descriptor },
        ] {
            let changed_shipment = IndependentRebuildRequest {
                shipment,
                ..plan.independent_request(build)
            };
            assert!(!changed_shipment.matches_unsigned(unsigned));
        }

        // A frontend observation may identify the exact bytes of the local
        // build and still have no authenticated association with this request.
        let output_sha256 = mrml_crypto::Sha256::digest(rebuilt)
            .map(|byte| std::format!("{byte:02x}"))
            .concat();
        let local_record = std::format!(
            "compiled-binary|version=1|package={package}|output=service.efi|target=UEFI|compile_target={}|profile={}|feature_profile=default|bytes={}|sha256={output_sha256}|staged_path=target/retained/service.efi\n",
            request.build.target, request.build.profile, rebuilt.len(),
        );
        assert!(matches!(
            mrml_kernel::BuildReceipt::decode(local_record.as_bytes()),
            Err(mrml_kernel::BuildReceiptError::Malformed)
        ));
        assert!(matches!(
            plan.compare(&shipped, None, &artifact_root), Err(Refusal::MissingRebuild)
        ));

        let evidence = |payload| Some(RebuildEvidence { release_digest: descriptor.release_digest, payload });
        assert!(matches!(
            plan.compare(&shipped, Some(RebuildEvidence { release_digest: [0; 64], payload: rebuilt }), &artifact_root),
            Err(Refusal::RebuildReleaseMismatch)
        ));
        let builder_seed = [0x73; 32];
        let builder_key = ed25519_public(&builder_seed);
        let request_digest = Sha3_512::digest(unsigned);
        let builder_root = ObjectId(810);
        let builder_object = ObjectId(811);
        let id = SettingId::new(1).unwrap();
        let schema = SettingSchema::bytes(id, builder_object, 64).unwrap();
        let mut builder_config = ConfigurationService::<1, 8>::new(builder_root, &[schema]).unwrap();
        let mut builder_caps = CapabilitySpace::<4>::new();
        let owner = builder_caps.insert(builder_root, Rights::CONTROL).unwrap();
        let builder_read = builder_caps.insert(builder_object, Rights::READ).unwrap();
        let checkpoint_read = builder_caps.insert(builder_root, Rights::READ).unwrap();
        let write = builder_caps.insert(builder_object, Rights::WRITE).unwrap();
        let mut empty_bytes = [0; 1024];
        let empty_checkpoint = builder_config.export_checkpoint(
            &builder_caps, checkpoint_read, &mut empty_bytes,
        ).unwrap();
        let mut tx = ConfigTransaction::<1>::new(builder_config.revision());
        tx.push(ConfigUpdate::new(id, write, builder_policy_value(&request_digest, &builder_key).unwrap())).unwrap();
        let revision = builder_config.commit(&builder_caps, owner, &tx).unwrap();
        let policy = |key, revision| FixtureBuilderPolicy {
            config: &builder_config,
            owner,
            setting: CommittedSetting { id, read: builder_read, revision },
            key,
        };
        let body = builder_result_body(&request_digest, rebuilt);
        let signed = |body: &[u8], seed: &[u8; 32]| {
            let mut wire = body.to_vec();
            wire.extend_from_slice(&ed25519_sign(seed, body));
            wire
        };
        let result = signed(&body, &builder_seed);
        assert!(matches!(
            request.verify_builder_result(None, &builder_caps, &result, rebuilt),
            Err(Refusal::BuilderPolicy)
        ));
        let wrong_key = ed25519_public(&[0x74; 32]);
        for rejected in [policy(&wrong_key, revision), policy(&builder_key, revision + 1)] {
            assert!(matches!(
                request.verify_builder_result(Some(rejected), &builder_caps, &result, rebuilt),
                Err(Refusal::BuilderPolicy)
            ));
        }
        let verify = |wire: &[u8]| request.verify_builder_result(
            Some(policy(&builder_key, revision)), &builder_caps, wire, rebuilt,
        );
        assert!(matches!(verify(unsigned), Err(Refusal::BuilderResult)));
        assert!(matches!(verify(&result[..result.len() - 1]), Err(Refusal::BuilderResult)));
        assert!(matches!(verify(&signed(&body, &[0x74; 32])), Err(Refusal::BuilderResult)));
        for offset in [0, 64, 72, 136] {
            let mut changed = body;
            changed[BUILDER_RESULT.len() + offset] ^= 1;
            assert!(matches!(verify(&signed(&changed, &builder_seed)), Err(Refusal::BuilderResult)));
        }
        assert!(matches!(
            request.verify_builder_result(
                Some(policy(&builder_key, revision)), &builder_caps, &result, &rebuilt[..rebuilt.len() - 1],
            ),
            Err(Refusal::BuilderResult)
        ));
        let mut retained = [0; 1024];
        let checkpoint = builder_config.export_checkpoint(&builder_caps, checkpoint_read, &mut retained).unwrap();
        let recover_builder = |bytes: &[u8], checkpoint: Option<ConfigurationCheckpoint>| {
            let checkpoint = checkpoint.ok_or(Refusal::BuilderPolicy)?;
            if bytes.len() != checkpoint.length {
                return Err(Refusal::BuilderPolicy);
            }
            ConfigurationService::<1, 8>::recover_checkpoint(&builder_caps, owner, bytes, checkpoint.digest)
                .map_err(|_| Refusal::BuilderPolicy)
        };
        let retained = &retained[..checkpoint.length];
        assert!(matches!(recover_builder(retained, None), Err(Refusal::BuilderPolicy)));
        let recovered_builder = recover_builder(retained, Some(checkpoint)).unwrap();
        let recovered_policy = |config, revision| FixtureBuilderPolicy {
            config,
            owner,
            setting: CommittedSetting { id, read: builder_read, revision },
            key: &builder_key,
        };
        let empty = recover_builder(&empty_bytes[..empty_checkpoint.length], Some(empty_checkpoint)).unwrap();
        assert!(matches!(
            request.verify_builder_result(
                Some(recovered_policy(&empty, revision)), &builder_caps, &result, rebuilt,
            ),
            Err(Refusal::BuilderPolicy)
        ));
        let recovered_result = request.verify_builder_result(
            Some(recovered_policy(&recovered_builder, revision)), &builder_caps, &result, rebuilt,
        ).unwrap();
        let rebuilt_candidate = plan.compare(&shipped, Some(recovered_result), &artifact_root).unwrap();

        // An independently selected newer checkpoint disables this pin. The
        // old signed result remains intact and must be rechecked after recovery.
        let mut revoke = ConfigTransaction::<1>::new(builder_config.revision());
        revoke.push(ConfigUpdate::new(id, write, ConfigValue::bytes(&[]).unwrap())).unwrap();
        let revoked_revision = builder_config.commit(&builder_caps, owner, &revoke).unwrap();
        let mut revoked_bytes = [0; 1024];
        let revoked_checkpoint = builder_config.export_checkpoint(
            &builder_caps, checkpoint_read, &mut revoked_bytes,
        ).unwrap();
        assert!(matches!(
            recover_builder(retained, Some(revoked_checkpoint)), Err(Refusal::BuilderPolicy)
        ));
        let revoked = recover_builder(
            &revoked_bytes[..revoked_checkpoint.length], Some(revoked_checkpoint),
        ).unwrap();
        for stale_or_revoked in [revision, revoked_revision] {
            assert!(matches!(
                request.verify_builder_result(
                    Some(recovered_policy(&revoked, stale_or_revoked)), &builder_caps, &result, rebuilt,
                ),
                Err(Refusal::BuilderPolicy)
            ));
        }
        if independent.is_some() {
            let (_, _, _, installed) = crate::tests::configuration_release_records();
            let observed = RecoverySnapshot { installed, channel: b"stable" };
            let fresh = read(current_bytes, Some(current), floor).unwrap();
            let accept_retained = |policy| -> Result<(), Refusal> {
                let evidence = request.verify_builder_result(policy, &builder_caps, &result, rebuilt)?;
                let candidate = plan.compare(&shipped, Some(evidence), &artifact_root)?;
                let recovery_owner = RecoveryOwner::new(&fresh, control, settings.signers.read);
                candidate.prepare(&recovery_owner, observed)?
                    .compare_current(&caps, observed, next, release, &statement, &shipped)
            };
            assert_eq!(accept_retained(Some(recovered_policy(&recovered_builder, revision))), Ok(()));
            assert_eq!(accept_retained(None), Err(Refusal::BuilderPolicy));
            assert_eq!(
                accept_retained(Some(recovered_policy(&revoked, revoked_revision))),
                Err(Refusal::BuilderPolicy)
            );
        }
        if independent.is_none() {
            let (_, _, _, installed) = crate::tests::configuration_release_records();
            let observed = RecoverySnapshot { installed, channel: b"stable" };
            let fresh = read(current_bytes, Some(current), floor).unwrap();
            let owner = RecoveryOwner::new(&fresh, control, settings.signers.read);
            let compare = rebuilt_candidate.prepare(&owner, observed).unwrap();
            let call = |plan: &RecoveryComparison<'_>| -> Result<(), Refusal> {
                plan.compare_current(&caps, observed, next, release, &statement, &shipped)
            };
            assert_eq!(call(&compare), Ok(()));
            let wrong_access = RecoveryOwner::new(&fresh, control, settings.roster.read);
            assert!(matches!(call(&rebuilt_candidate.prepare(&wrong_access, observed).unwrap()),
                Err(Refusal::Config(_))));

            let reload = RecoveryOwner::new(&fresh, control, settings.signers.read);
            let before_reload = rebuilt_candidate.prepare(&reload, observed).unwrap();
            reload.reload(&fresh).unwrap();
            assert_eq!(call(&before_reload), Err(Refusal::RecoveryOwnerChanged));
            reload.reload(&unbound).unwrap();
            assert_eq!(call(&before_reload), Err(Refusal::RecoveryCheckpoint));

            let closing = RecoveryOwner::new(&fresh, control, settings.signers.read);
            let before_close = rebuilt_candidate.prepare(&closing, observed).unwrap();
            closing.state.set(RecoveryOwnerState::Closed);
            assert_eq!(call(&before_close), Err(Refusal::RecoveryOwnerClosed));

            let retiring = RecoveryOwner::new(&fresh, control, settings.signers.read);
            let before_retire = rebuilt_candidate.prepare(&retiring, observed).unwrap();
            retiring.state.set(RecoveryOwnerState::Retired);
            assert_eq!(call(&before_retire), Err(Refusal::RecoveryOwnerRetired));
            assert_eq!(retiring.reload(&fresh), Err(Refusal::RecoveryOwnerRetired));
            assert_eq!(
                compare.compare_current(&caps, RecoverySnapshot { installed: candidate_identity, ..observed },
                    next, release, &statement, &shipped),
                Err(Refusal::InstalledPredecessor),
            );
            assert_eq!(
                compare.compare_current(&caps, RecoverySnapshot { channel: b"other", ..observed },
                    next, release, &statement, &shipped),
                Err(Refusal::RecoveryChannel),
            );
            let mut other_artifact = shipped.clone();
            other_artifact[0] ^= 1;
            assert_eq!(compare.compare_current(&caps, observed, next, release, &statement, &other_artifact),
                Err(Refusal::ArtifactDigest));
            assert_eq!(compare.compare_current(&caps, observed, prior, release, &statement, &shipped),
                Err(Refusal::RecoveryCandidate));
            let mut other_statement = statement.clone();
            let issued_at = PURPOSE.len() + 1 + CHANNEL.len() + 8 + 64;
            other_statement[issued_at] += 1;
            assert_eq!(compare.compare_current(&caps, observed, next, release, &other_statement, &shipped),
                Err(Refusal::RecoveryCandidate));
        }
        let mut damaged = rebuilt.to_vec();
        damaged[0x201] ^= 1;
        assert!(matches!(
            plan.compare(&shipped, evidence(&damaged), &artifact_root),
            Err(Refusal::RebuildMismatch)
        ));
    } else {
        // The joined HTTPS fixture serves a different package format and row.
        assert!(matches!(checked.bind_rebuild(release, &statement, package.as_bytes(), descriptor),
            Err(Refusal::ComparisonDescriptor)));
    }
    for wrong in [
        ComparisonDescriptor { release_digest: [0; 64], ..descriptor },
        ComparisonDescriptor { sha512: [0; 64], ..descriptor },
        ComparisonDescriptor { sha3: [0; 64], ..descriptor },
        ComparisonDescriptor { kind: mrml_kernel::ArtifactKind::VmImage, ..descriptor },
    ] {
        assert!(matches!(checked.bind_rebuild(release, &statement, package.as_bytes(), wrong),
            Err(Refusal::ComparisonDescriptor)));
    }
    assert!(matches!(
        receiver.check_detached_witness(metadata(), None), Err(Refusal::MissingWitness)
    ));
    let other_digest = Sha3_512::digest(b"another fixture metadata identity");
    for mismatched in [
        MetadataIdentity { channel: b"other", ..metadata() },
        MetadataIdentity { release_digest: &other_digest, ..metadata() },
        MetadataIdentity { statement_digest: &other_digest, ..metadata() },
    ] {
        assert!(matches!(
            receiver.check_detached_witness(mismatched, Some(detached)),
            Err(Refusal::WrongMetadata)
        ));
    }
    let alternate_suffix = [other_digest];
    for substituted in [
        DetachedWitness { scope: &other_namespace, signatures: &wrong_signatures, ..detached },
        DetachedWitness { suffix: &alternate_suffix, ..detached },
    ] {
        assert!(matches!(
            receiver.check_detached_witness(metadata(), Some(substituted)),
            Err(Refusal::WrongExtension)
        ));
    }

    if shared.is_some() {
        let alternate = read_public("alternate.bin", 106000);
        let (signature, bytes) = alternate.split_first_chunk::<64>().unwrap();
        let other = selected(bind(prior).unwrap(), bytes, signature).unwrap();
        assert_eq!(other.checked.release_digest(), receiver.checked.release_digest());
        assert!(matches!(
            other.check_detached_witness(MetadataIdentity {
                channel: other.checked.channel(),
                release_digest: other.checked.release_digest(),
                statement_digest: other.checked.statement_digest(),
            }, Some(detached)),
            Err(Refusal::WrongExtension)
        ));
        assert!(matches!(
            bind(Head { index: prior.index - 1, ..prior }), Err(Refusal::StaleHead)
        ));
        return;
    }

    let different_floor = read(current_bytes, Some(current), NonZeroU64::new(18)).unwrap();
    let different_prior = different_floor.bind(&caps, control, settings, &roles, &roster, prior).unwrap();
    let different = selected(different_prior, &statement, &signed).unwrap();
    assert_eq!(different.receive(&receiver.association, &suffix, &signatures), Err(Refusal::WrongExtension));

    let mut alternate_seeds = [witness_seeds[0], [0x34; 32]];
    alternate_seeds.sort_unstable_by_key(ed25519_public);
    let other_roster = Roster::new(alternate_seeds.map(|seed| ed25519_public(&seed)), &roles).unwrap();
    assert!(recovered.bind(&caps, control, settings, &roles, &other_roster, prior).is_err());
    let other_signatures = alternate_seeds.map(|seed| ed25519_sign(&seed, &message));
    assert_eq!(receiver.receive(&receiver.association, &suffix, &other_signatures), Err(Refusal::WrongExtension));

    let mut changed = statement.clone();
    let issued_offset = mrml_package_format::ONLINE_STATEMENT_PREFIX.len() + 1 + CHANNEL.len() + 8 + 64;
    changed[issued_offset] += 1;
    let changed_signature = ed25519_sign(&statement_seed, &changed);
    let changed_receiver = selected(bind(prior).unwrap(), &changed, &changed_signature).unwrap();
    assert_eq!(changed_receiver.receive(&receiver.association, &suffix, &signatures), Err(Refusal::WrongExtension));
    assert_eq!(changed_receiver.receive(&changed_receiver.association, &suffix, &signatures), Err(Refusal::WrongExtension));

    changed[mrml_package_format::ONLINE_STATEMENT_PREFIX.len() + 1] = b'u';
    assert!(selected(bind(prior).unwrap(), &changed, &ed25519_sign(&statement_seed, &changed)).is_err());
    let mut altered_release = release.to_vec();
    *altered_release.last_mut().unwrap() ^= 1;
    let altered_statement = crate::tests::configuration_online_artifact(
        &altered_release, package.as_bytes(), REBUILD_VERSION, shipped.len() as u64, sha512, sha3,
    );
    assert!(WitnessReceiver::new(
        bind(prior).unwrap(), &caps, control, make_roles(), &statement_key, &altered_release,
        &altered_statement, &ed25519_sign(&statement_seed, &altered_statement),
    ).is_err());
}
