//! Explicit installed-startup policy for a stopped, single-vCPU service pair.
use super::*;
use mrml_package_format::ActivatedSystemRelease;

const MAGIC: &[u8; 8] = b"MRMLPBG1";
const BYTES: usize = 64;

/// The owner admits this dedicated setting and writes it through a normal
/// configuration transaction. An absent value disables the startup path.
#[derive(Clone, Copy)]
pub struct InstalledPairBudgetSetting(pub SettingId);

impl InstalledPairBudgetSetting {
    pub const OBJECT: ObjectId = ObjectId(0x4d52_5042_5544_4731);

    pub fn schema(self) -> Result<SettingSchema, ConfigError> {
        SettingSchema::bytes(self.0, Self::OBJECT, BYTES as u8)
    }

    /// Version one reserves one stopped vCPU per domain. The page limit
    /// includes equally sized staging and guest image allocations.
    pub fn stage<const N: usize>(
        self,
        transaction: &mut ConfigTransaction<N>,
        write: Capability,
        activation: ActivatedSystemRelease,
        domains: [ServiceDomainResources; 2],
    ) -> Result<(), ConfigError> {
        let mut encoded = [0; BYTES];
        encoded[..8].copy_from_slice(MAGIC);
        encoded[8..40].copy_from_slice(&activation_digest(activation)?);
        if domains[0].domain == domains[1].domain {
            return Err(ConfigError::InvalidValue);
        }
        for (slot, domain) in encoded[40..].chunks_exact_mut(12).zip(domains) {
            let pages = u32::try_from(domain.total_pages).map_err(|_| ConfigError::InvalidValue)?;
            if domain.vcpus != 1 || domain.domain.0 == 0 || pages == 0 || pages % 2 != 0 {
                return Err(ConfigError::InvalidValue);
            }
            slot[..8].copy_from_slice(&domain.domain.0.to_le_bytes());
            slot[8..].copy_from_slice(&pages.to_le_bytes());
        }
        transaction.push(ConfigUpdate::new(
            self.0,
            write,
            ConfigValue::bytes(&encoded)?,
        ))
    }

    pub(crate) fn read<const S: usize, const A: usize, const C: usize>(
        self,
        configuration: &ConfigurationService<S, A>,
        caps: &CapabilitySpace<C>,
        read: Capability,
        activation: ActivatedSystemRelease,
    ) -> Result<[ServiceDomainResources; 2], ConfigError> {
        if configuration.entry(self.0)?.schema != self.schema()? {
            return Err(ConfigError::SchemaViolation);
        }
        let record = configuration.read(caps, read, self.0)?;
        let value = record.value.ok_or(ConfigError::MissingSetting)?;
        let bytes = value.as_bytes();
        if record.revision == 0
            || record.revision != configuration.revision()
            || value.kind() != ValueKind::Bytes
            || bytes.len() != BYTES
            || &bytes[..8] != MAGIC
            || bytes[8..40] != activation_digest(activation)?
        {
            return Err(ConfigError::InvalidValue);
        }
        let domain = |offset| -> Result<ServiceDomainResources, ConfigError> {
            let id = read_u64(bytes, offset)?;
            let pages = read_u32(bytes, offset + 8)?;
            if id == 0 || pages == 0 || pages % 2 != 0 {
                return Err(ConfigError::InvalidValue);
            }
            Ok(ServiceDomainResources {
                domain: ObjectId(id),
                vcpus: 1,
                total_pages: u64::from(pages),
            })
        };
        let pair = [domain(40)?, domain(52)?];
        if pair[0].domain == pair[1].domain {
            return Err(ConfigError::InvalidValue);
        }
        Ok(pair)
    }
}

pub(super) fn activation_digest(activation: ActivatedSystemRelease) -> Result<[u8; 32], ConfigError> {
    let mut hash = Sha3_256::new();
    hash.update(b"MRML installed stopped service pair activation v1");
    let generation = activation.generation();
    hash.update(&generation.generation().to_le_bytes());
    hash.update(generation.generation_digest());
    hash.update(generation.interface_catalog_digest());
    hash.update(&generation.activation_sequence().to_le_bytes());
    hash.update(&generation.source_object().to_le_bytes());
    hash.update(&generation.source_generation().to_le_bytes());
    let release = activation.release();
    hash.update(release.content_digest());
    hash.update(release.key_id());
    hash.update(
        release
            .runtime_inventory_digest()
            .ok_or(ConfigError::InvalidValue)?,
    );
    Ok(hash.finalize())
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>
{
    /// Load both budgets from the same committed recovery. Only the capacity
    /// holder can spend them, and the visitor receives only the stopped pair.
    pub fn with_configured_service_pair<
        T,
        const READ: usize,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const CPU: usize,
    >(
        &mut self,
        setting: InstalledPairBudgetSetting,
        caps: &CapabilitySpace<READ>,
        read: Capability,
        capacity: &mut ServicePairCapacity<'_, P, O, M, C, B, V, CPU>,
        files: &InstalledServiceImages<'_>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        scratch: &mut [u8],
        bind: impl FnOnce(ServiceGuestPair<'_>) -> T,
    ) -> Result<T, ServiceGuestPairError> {
        let activation = self.installed_admission().release().active_release();
        let domains = setting
            .read(
                self.configuration().recovered().configuration(),
                caps,
                read,
                activation,
            )
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let request = ServicePairProvisionRequest {
            activation,
            policy: self.policy(),
            domains,
        };
        capacity.with_provisioned_installed_pair(self, request, files, roles, scratch, bind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_package_format::{ActivatedSystemGeneration, SystemReleaseIdentity};

    #[test]
    fn committed_approval_expires_on_reactivation_or_configuration_change() {
        let activation = |sequence| {
            ActivatedSystemRelease::new(
                ActivatedSystemGeneration::new(1, [1; 64], [2; 64], sequence, 3, 4).unwrap(),
                SystemReleaseIdentity::from_digests([3; 64], [4; 64], Some([5; 64])).unwrap(),
            )
        };
        let ids = [ObjectId(17), ObjectId(18)];
        let domains = ids.map(|domain| ServiceDomainResources {
            domain,
            vcpus: 1,
            total_pages: 4,
        });
        let setting = InstalledPairBudgetSetting(SettingId::new(1).unwrap());
        let other = SettingId::new(2).unwrap();
        let root = ObjectId(19);
        let mut service = ConfigurationService::<2, 2>::new(
            root,
            &[
                setting.schema().unwrap(),
                SettingSchema::boolean(other, ObjectId(20)).unwrap(),
            ],
        )
        .unwrap();
        let mut space = CapabilitySpace::<4>::new();
        let control = space.insert(root, Rights::CONTROL).unwrap();
        let read = space
            .insert(InstalledPairBudgetSetting::OBJECT, Rights::READ)
            .unwrap();
        let write = space
            .insert(InstalledPairBudgetSetting::OBJECT, Rights::WRITE)
            .unwrap();
        let other_write = space.insert(ObjectId(20), Rights::WRITE).unwrap();
        let mut policy = ConfigTransaction::<1>::new(0);
        setting
            .stage(&mut policy, write, activation(1), domains)
            .unwrap();
        service.commit(&space, control, &policy).unwrap();
        let approved = setting.read(&service, &space, read, activation(1)).unwrap();
        assert_eq!(
            approved.map(|m| (m.domain, m.vcpus, m.total_pages)),
            ids.map(|id| (id, 1, 4))
        );
        assert!(setting.read(&service, &space, read, activation(2)).is_err());
        let mut changed = ConfigTransaction::<1>::new(1);
        changed
            .push(ConfigUpdate::new(
                other,
                other_write,
                ConfigValue::boolean(true),
            ))
            .unwrap();
        service.commit(&space, control, &changed).unwrap();
        assert!(setting.read(&service, &space, read, activation(1)).is_err());
    }
}
