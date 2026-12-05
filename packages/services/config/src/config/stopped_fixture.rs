//! Owner-selected, stopped-only fixture reservation. No runtime CPU authority.
use super::*;
use mrml_kernel::{
    ActiveMicrovmGuestRam, PeImage, SignedArtifact, TrustRoot, VcpuReservationId,
    prepare_microvm_guest_ram, reserve_microvm_guest_ram,
};
use mrml_package_format::{ActivatedSystemRelease, BootPackageRole, parse, parse_release};

const RELEASE: [u8; 64] = [
    0xc7, 0xa5, 0x3e, 0x30, 0xc6, 0xc0, 0x24, 0x3a, 0xe4, 0x49, 0x77, 0xc5, 0xe6, 0xe1, 0x02, 0x06,
    0xa1, 0xd9, 0x7d, 0xb4, 0xe9, 0xba, 0xb2, 0x13, 0xcd, 0xd0, 0x86, 0xb0, 0x47, 0x5c, 0x71, 0x72,
    0x12, 0x2d, 0x55, 0xff, 0x78, 0x87, 0x18, 0xd2, 0xb8, 0x70, 0xe2, 0xd3, 0x27, 0xef, 0x1d, 0x6f,
    0x20, 0xe8, 0x9d, 0x3b, 0x3a, 0x6f, 0xa3, 0x44, 0x9c, 0xf2, 0x74, 0xe2, 0x3b, 0x30, 0x9c, 0x9c,
];
const PING: [u8; 64] = [
    0x6d, 0x34, 0x32, 0xc0, 0x83, 0x12, 0xed, 0xd5, 0x41, 0xc6, 0x60, 0x4b, 0x3d, 0x9c, 0x81, 0x86,
    0xfe, 0xe5, 0x52, 0x7e, 0xee, 0x04, 0xbb, 0x2c, 0xc4, 0x4f, 0xa1, 0x7d, 0x43, 0x1c, 0x37, 0x43,
    0xe1, 0x55, 0x1c, 0xe8, 0xee, 0xfe, 0x51, 0x02, 0x81, 0xc0, 0x36, 0x28, 0xea, 0x38, 0x3c, 0xac,
    0x62, 0x78, 0x96, 0x53, 0xf1, 0x45, 0x97, 0x02, 0x05, 0x47, 0x3e, 0x17, 0x8b, 0xa4, 0xa1, 0x45,
];
const PONG: [u8; 64] = [
    0x21, 0x98, 0x6f, 0xa4, 0x07, 0xb7, 0x8c, 0x43, 0xce, 0x4e, 0x34, 0x27, 0xd7, 0x8b, 0x59, 0x1a,
    0xc5, 0x81, 0x8a, 0x87, 0x43, 0x18, 0x3d, 0x35, 0x2e, 0x55, 0xfa, 0xe0, 0xba, 0x57, 0x6e, 0xad,
    0x9f, 0x36, 0xa9, 0xef, 0xe3, 0xf1, 0x04, 0x08, 0x0f, 0x43, 0x48, 0x7f, 0x46, 0xf2, 0x93, 0xdd,
    0x93, 0xd2, 0x27, 0xd0, 0x52, 0x72, 0x7d, 0x5b, 0xba, 0x1f, 0x94, 0xc6, 0x4b, 0x63, 0x7f, 0x35,
];
const PING_DOMAIN: u64 = 0x5a49_4d5f_5a53_5444;
const PONG_DOMAIN: u64 = 0x5a49_4d5f_4445_504c;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
const BOOT: [u8; 64] = [
    0x3a, 0xc3, 0x41, 0x96, 0xc0, 0x1e, 0x25, 0xf3, 0x5c, 0x20, 0x40, 0x8f, 0x08, 0x39, 0x26, 0x8f,
    0x6f, 0x52, 0xf6, 0x2c, 0xbd, 0xc1, 0xc2, 0x18, 0x04, 0x26, 0xbb, 0xf7, 0x42, 0x52, 0x95, 0x90,
    0xd5, 0x98, 0xeb, 0x56, 0xb3, 0xf6, 0x88, 0xa2, 0x40, 0xca, 0x26, 0xa7, 0x1f, 0x82, 0xcd, 0x00,
    0xf2, 0x47, 0x62, 0x62, 0x7f, 0x83, 0xaa, 0xf3, 0x87, 0x94, 0x03, 0x2f, 0x3c, 0x74, 0x12, 0x5a,
];
#[cfg(not(all(test, feature = "stopped-replacement-fixture")))]
const BOOT: [u8; 64] = [
    0xfb, 0x18, 0x8d, 0x02, 0xba, 0x03, 0x48, 0x1d, 0xa3, 0x70, 0xcb, 0xa3, 0x9f, 0x38, 0x70, 0xae,
    0xc4, 0xb2, 0x30, 0xb4, 0x8a, 0x91, 0x01, 0x55, 0xec, 0x2d, 0x95, 0x5f, 0xf2, 0xd7, 0x04, 0xb5,
    0x3a, 0xdd, 0x89, 0xf4, 0x58, 0x58, 0x33, 0xc0, 0x36, 0xf5, 0x47, 0x08, 0x56, 0x47, 0xf4, 0x8a,
    0xf9, 0x07, 0xdc, 0x34, 0xde, 0xa1, 0xdd, 0xd9, 0x6a, 0xfb, 0x8c, 0x95, 0x27, 0x00, 0xe3, 0x5e,
];
#[cfg(all(test, feature = "stopped-replacement-fixture"))]
const BOOT_SIGNER: [u8; 64] = [
    0x8f, 0x20, 0xe0, 0xb0, 0xa1, 0xde, 0x5a, 0xa3, 0x38, 0xe4, 0xca, 0x07, 0xf0, 0xa7, 0x1d, 0xe7,
    0xd4, 0x74, 0xf0, 0xc7, 0xd4, 0xb5, 0xee, 0x94, 0x46, 0x64, 0x3b, 0x80, 0x01, 0x1f, 0xe1, 0x12,
    0x98, 0x4f, 0x97, 0x46, 0x3a, 0x10, 0xe3, 0xb1, 0x67, 0x5d, 0x7c, 0x62, 0xd6, 0x24, 0xa1, 0xa7,
    0x2d, 0x34, 0x6a, 0x37, 0xff, 0x52, 0x9f, 0xc2, 0xf5, 0xb0, 0x16, 0xf7, 0x0e, 0xe5, 0xff, 0xfe,
];
#[cfg(not(all(test, feature = "stopped-replacement-fixture")))]
const BOOT_SIGNER: [u8; 64] = [
    0x2d, 0x73, 0x20, 0x64, 0x2c, 0xd3, 0x29, 0xff, 0xa9, 0xf4, 0x65, 0x27, 0x52, 0x76, 0x5f, 0x4b,
    0x32, 0x29, 0xb5, 0x43, 0xce, 0x92, 0xc7, 0xb0, 0x54, 0x06, 0x40, 0x28, 0x35, 0xdd, 0x12, 0x73,
    0xdf, 0x96, 0x38, 0x41, 0x67, 0x2a, 0x75, 0x79, 0xa7, 0x0f, 0x2c, 0x3a, 0x2c, 0x10, 0x18, 0xa2,
    0x2c, 0x6a, 0x1d, 0x6e, 0xd0, 0x9c, 0xa2, 0x71, 0x4e, 0x8d, 0x7b, 0x8f, 0x8a, 0x52, 0x08, 0x2e,
];
#[cfg(all(test, feature = "stopped-replacement-fixture"))]
const PACKAGE_SIGNER: [u8; 64] = [
    0xfb, 0x24, 0x8a, 0xdf, 0x10, 0x12, 0x1f, 0x3a, 0x1a, 0xca, 0xa8, 0xfc, 0xdc, 0x0b, 0x13, 0x49,
    0xee, 0xb0, 0xda, 0x08, 0x0b, 0x25, 0x4c, 0x42, 0x46, 0x43, 0x8e, 0xf2, 0x31, 0x26, 0x27, 0x29,
    0xcb, 0x63, 0x6f, 0xd7, 0x8e, 0xb8, 0x11, 0x11, 0xff, 0xe1, 0xdd, 0xb4, 0xa5, 0x84, 0xee, 0xd9,
    0xa0, 0x27, 0xee, 0x57, 0x72, 0x94, 0xdc, 0xc2, 0xd7, 0x57, 0xdc, 0xfa, 0x14, 0xbe, 0xfd, 0xb3,
];
#[cfg(not(all(test, feature = "stopped-replacement-fixture")))]
const PACKAGE_SIGNER: [u8; 64] = [
    0xaf, 0x4e, 0xe4, 0xb5, 0xb5, 0x4a, 0x74, 0xba, 0x1a, 0x7d, 0x74, 0xc8, 0x34, 0x33, 0x53, 0x8c,
    0xff, 0x9f, 0x59, 0x35, 0x19, 0x9c, 0x32, 0x3e, 0x4d, 0xea, 0x72, 0x62, 0x17, 0x1a, 0xfc, 0xd9,
    0x94, 0x45, 0xeb, 0x11, 0x80, 0xb0, 0xd4, 0xd2, 0x10, 0xf2, 0xac, 0xd9, 0xdd, 0x01, 0x48, 0x7c,
    0xd2, 0x05, 0x89, 0x5c, 0xcb, 0x3e, 0x41, 0xfb, 0xd3, 0x91, 0x56, 0x8a, 0xec, 0x6a, 0x05, 0x21,
];
#[cfg(all(test, feature = "stopped-replacement-fixture"))]
const KERNEL_SIGNER: [u8; 64] = [
    0xb9, 0x5b, 0xf1, 0x47, 0xd0, 0x13, 0x08, 0x4d, 0xc4, 0x86, 0xfa, 0xd0, 0x5d, 0x4c, 0x80, 0x63,
    0x4f, 0xf9, 0x2d, 0x8c, 0x48, 0xbd, 0x63, 0x5e, 0xee, 0xaa, 0x93, 0x83, 0x00, 0xfb, 0x76, 0x40,
    0x90, 0xfe, 0x6e, 0x0a, 0x40, 0x2f, 0x57, 0x83, 0x09, 0x78, 0x53, 0x20, 0x50, 0x4a, 0xa7, 0x15,
    0xd1, 0xe1, 0x1e, 0x09, 0x5e, 0x99, 0x04, 0xd2, 0xdc, 0x24, 0xb5, 0x6c, 0xb1, 0xb5, 0xdf, 0x3e,
];
#[cfg(not(all(test, feature = "stopped-replacement-fixture")))]
const KERNEL_SIGNER: [u8; 64] = [
    0xe0, 0xbc, 0x53, 0xbb, 0x41, 0x3b, 0x52, 0x67, 0x56, 0x99, 0x8c, 0xb3, 0xfb, 0x3d, 0xdd, 0x36,
    0x8b, 0x2b, 0x99, 0xce, 0x28, 0xef, 0x5f, 0xde, 0x2c, 0xc8, 0x90, 0x76, 0x2f, 0xf5, 0x05, 0x78,
    0x7a, 0x30, 0x17, 0x71, 0x99, 0x69, 0x91, 0x20, 0xca, 0x91, 0x52, 0x27, 0x56, 0x90, 0xd6, 0xff,
    0x9a, 0x11, 0x02, 0xe5, 0xab, 0x49, 0xef, 0x22, 0xe5, 0x97, 0xc4, 0x56, 0xfc, 0x66, 0x28, 0xb7,
];
const SUPERVISOR: [u8; 32] = [
    0x0e, 0xb8, 0x5e, 0xb8, 0x95, 0x04, 0xc7, 0xa1, 0xa2, 0x10, 0xf0, 0x6b, 0x6c, 0x0b, 0xac, 0x84,
    0xe2, 0x19, 0x09, 0xf9, 0xe0, 0xc1, 0xee, 0x6a, 0x78, 0xff, 0xee, 0x84, 0x3d, 0xbc, 0x9b, 0xe6,
];
const RELEASE_SIGNER: [u8; 64] = [
    0xd5, 0x8d, 0x4f, 0xf5, 0x15, 0x50, 0x16, 0x66, 0x74, 0x1a, 0x54, 0xfe, 0xff, 0xdd, 0x41, 0x2f,
    0xa5, 0xf4, 0x8c, 0x3a, 0x9a, 0x33, 0x60, 0x34, 0xd1, 0x13, 0x4d, 0xb3, 0x3e, 0xd6, 0x17, 0x7c,
    0x70, 0x18, 0xb3, 0xaf, 0xc3, 0x0e, 0x88, 0xe1, 0xef, 0x6d, 0x84, 0xf0, 0xa6, 0xee, 0x83, 0x2c,
    0x18, 0xcb, 0x0b, 0xf0, 0xa4, 0xe4, 0xf8, 0x00, 0x6d, 0x48, 0x67, 0x41, 0xfd, 0xc1, 0x90, 0x77,
];
pub(crate) const MEMBERS: [(ObjectId, [u8; 64]); 2] =
    [(ObjectId(PING_DOMAIN), PING), (ObjectId(PONG_DOMAIN), PONG)];

pub struct StoppedFixtureSupervisor<'a>(VerifiedExecutable<'a>);
impl<'a> StoppedFixtureSupervisor<'a> {
    pub fn verify(
        manifest: &[u8],
        package: &[u8],
        scratch: &'a mut [u8],
    ) -> Result<Self, ConfigError> {
        let e = ConfigError::InvalidValue;
        let m = parse_release(manifest, true).map_err(|_| e)?;
        if m.version != 1
            || m.digest != BOOT
            || m.key_id != BOOT_SIGNER
            || !m.binds_exact_package(BootPackageRole::Kernel, 1, package)
        {
            return Err(e);
        }
        let p = parse(package, true, true).map_err(|_| e)?;
        if p.id != mrml_package_format::KERNEL_PACKAGE_ID
            || p.class != mrml_package_format::KERNEL_PACKAGE_CLASS
            || p.key_id != PACKAGE_SIGNER
            || p.version != 1
            || p.payload_count() != 1
        {
            return Err(e);
        }
        let payload = p.select("kernel", "x86_64").map_err(|_| e)?;
        if payload.raw_len > 256 * 1024 {
            return Err(e);
        }
        let buf = scratch.get_mut(..payload.raw_len).ok_or(e)?;
        payload.decode(buf).map_err(|_| e)?;
        let envelope = SignedArtifact::decode(buf).map_err(|_| e)?;
        let image = envelope
            .verify_executable(
                &TrustRoot::new(ArtifactKind::Kernel, KERNEL_SIGNER, 1),
                ArtifactKind::Kernel,
            )
            .map_err(|_| e)?;
        if envelope.version() != 1
            || mrml_crypto::Sha256::digest(envelope.payload()) != SUPERVISOR
            || !image.image().has_file_backed_rx_entry().map_err(|_| e)?
            || image.image().image_size() != 3 * 4096
        {
            return Err(e);
        }
        Ok(Self(image))
    }
    pub fn image(&self) -> &PeImage<'a> {
        self.0.image()
    }
    pub fn digest(&self) -> &[u8; 64] {
        self.0.artifact().digest()
    }
}

/// Separate schema and read/write capabilities from the workload image budget.
/// The fixed profile commits to the two ordered signed services and boot artifact.
#[derive(Clone, Copy)]
pub struct StoppedFixtureSetting(pub SettingId);
impl StoppedFixtureSetting {
    pub const OBJECT: ObjectId = ObjectId(0x5350_504c_4541_5331);
    pub fn schema(self) -> Result<SettingSchema, ConfigError> {
        SettingSchema::bytes(self.0, Self::OBJECT, 40)
    }
    pub(crate) fn value(activation: ActivatedSystemRelease) -> Result<ConfigValue, ConfigError> {
        if activation.release().content_digest() != &RELEASE
            || activation.release().key_id() != &RELEASE_SIGNER
        {
            return Err(ConfigError::InvalidValue);
        }
        let mut hash = Sha3_256::new();
        hash.update(b"MRML stopped ping/pong supervisor lease v1");
        hash.update(&crate::installed_pair_budget::activation_digest(
            activation,
        )?);
        hash.update(&BOOT);
        hash.update(&SUPERVISOR);
        let mut value = [0; 40];
        value[..8].copy_from_slice(b"MRMLSPV1");
        value[8..].copy_from_slice(&hash.finalize());
        ConfigValue::bytes(&value)
    }
    pub fn stage<const N: usize>(
        self,
        tx: &mut ConfigTransaction<N>,
        write: Capability,
        activation: ActivatedSystemRelease,
        _verified: &StoppedFixtureSupervisor<'_>,
    ) -> Result<(), ConfigError> {
        tx.push(ConfigUpdate::new(self.0, write, Self::value(activation)?))
    }
    pub(crate) fn check<const S: usize, const A: usize, const C: usize>(
        self,
        config: &ConfigurationService<S, A>,
        caps: &CapabilitySpace<C>,
        read: Capability,
        activation: ActivatedSystemRelease,
    ) -> Result<(), ConfigError> {
        if config.entry(self.0)?.schema != self.schema()? {
            return Err(ConfigError::SchemaViolation);
        }
        let record = config.read(caps, read, self.0)?;
        if record.revision == 0
            || record.revision != config.revision()
            || record.value != Some(Self::value(activation)?)
        {
            return Err(ConfigError::InvalidValue);
        }
        Ok(())
    }
}

pub struct LeasedStoppedPair<'a, 'loan> {
    pair: ServiceGuestPair<'a>,
    lease: &'loan SupervisorPairLease<'loan>,
}

impl<'a> LeasedStoppedPair<'a, '_> {
    pub fn lease(&self) -> &SupervisorPairLease<'_> {
        self.lease
    }

    /// Consume the original pair and validate both registrations before constructing either entry.
    pub fn with_registrations<R, E, T, Error>(
        self,
        register: impl FnMut(ReservedServiceGuest<'a>) -> Result<R, Error>,
        identify: impl Fn(&R) -> StoppedRegistrationIds,
        adopt: impl FnMut(R, &SupervisorPairLease<'_>) -> Result<E, Error>,
        mismatch: impl Fn() -> Error,
        inspect: impl FnOnce(StoppedServiceRegistrations<'_, E>) -> T,
    ) -> Result<T, Error> {
        let Self { pair, lease } = self;
        if pair.reservation_ids() != lease.registrations {
            return Err(mismatch());
        }
        let mut adopt = adopt;
        pair.with_adopted_stopped_registrations(
            register,
            identify,
            |r| adopt(r, lease),
            mismatch,
            inspect,
        )
    }
}

pub type StoppedRegistrationIds = (MemoryObjectId, MemoryObjectId, VcpuReservationId);
pub struct SupervisorPairLease<'a> {
    activation: ActivatedSystemRelease,
    registrations: [StoppedRegistrationIds; 2],
    charges: [ActiveMicrovmGuestRam; 2],
    supervisor: &'a StoppedFixtureSupervisor<'a>,
}
impl SupervisorPairLease<'_> {
    /// Canonical little-endian 312-byte MRMLSPP1 value, as compiled into the signed entry.
    pub fn record(&self, index: usize, digest: [u8; 64], domain: ObjectId) -> Option<[u8; 312]> {
        if MEMBERS.get(index) != Some(&(domain, digest)) {
            return None;
        }
        let (_, ram, vcpu) = self.registrations[index];
        let generation = self.activation.generation();
        let mut out = [0; 312];
        out[..8].copy_from_slice(b"MRMLSPP1");
        for (dest, bytes) in
            out[8..264]
                .chunks_exact_mut(64)
                .zip([RELEASE, digest, BOOT, *self.supervisor.digest()])
        {
            dest.copy_from_slice(&bytes);
        }
        for (dest, n) in out[264..304].chunks_exact_mut(8).zip([
            domain.0,
            generation.activation_sequence(),
            generation.source_object(),
            generation.source_generation(),
            1,
        ]) {
            dest.copy_from_slice(&n.to_le_bytes());
        }
        out[304..308].copy_from_slice(&ram.generation().to_le_bytes());
        out[308..].copy_from_slice(&vcpu.generation().to_le_bytes());
        Some(out)
    }

    pub fn registrations(&self) -> [StoppedRegistrationIds; 2] {
        self.registrations
    }
    pub fn charges(&self) -> [(MemoryObjectId, u64); 2] {
        self.charges.each_ref().map(|c| (c.object(), c.pages()))
    }
    pub fn activation(&self) -> ActivatedSystemRelease {
        self.activation
    }
    pub fn supervisor(&self) -> &StoppedFixtureSupervisor<'_> {
        self.supervisor
    }
}

const SUPERVISOR_REGION_PAGES: [u64; 4] = [32, 3, 1, 64];

// The guard is local to the installed owner's borrow, outside the KVM callback.
// Each allocation is registered for cleanup before any later fallible operation.
struct EntryPool<'a, 'pool, const P: usize, const O: usize, const M: usize, const C: usize> {
    pool: &'a mut ServicePairPool<'pool, P, O, M, C>,
    held: [Option<(MemoryObjectId, Capability)>; 2],
}
impl<const P: usize, const O: usize, const M: usize, const C: usize> EntryPool<'_, '_, P, O, M, C> {
    fn reserve(&mut self, index: usize) -> Result<ActiveMicrovmGuestRam, ServiceGuestPairError> {
        // Exact current image is three pages. Do not spend the six-page image quote.
        let regions = SUPERVISOR_REGION_PAGES;
        let (ram, control) = reserve_microvm_guest_ram(
            self.pool.ledger,
            self.pool.pool,
            self.pool.allocate,
            regions.iter().sum(),
            self.pool.capabilities,
        )
        .map_err(ServiceGuestPairError::Memory)?;
        self.held[index] = Some((ram.object(), control));
        let mut prepared =
            prepare_microvm_guest_ram(self.pool.ledger, ram, control, self.pool.capabilities)
                .map_err(ServiceGuestPairError::Ram)?;
        for pages in regions {
            prepared
                .consume_phase(pages)
                .map_err(ServiceGuestPairError::Ram)?;
        }
        prepared.complete().map_err(ServiceGuestPairError::Ram)
    }
}
impl<const P: usize, const O: usize, const M: usize, const C: usize> Drop
    for EntryPool<'_, '_, P, O, M, C>
{
    fn drop(&mut self) {
        for (object, control) in self.held.iter_mut().rev().filter_map(Option::take) {
            self.pool
                .ledger
                .release_object(object, control, self.pool.capabilities)
                .expect("exclusive fixture ledger after backend teardown");
        }
    }
}

/// A loan of the live Config owner and its two selected images. Spending a
/// reservation still requires the caller's original policy reads and ledgers.
pub struct StoppedFixtureRecovery<'a, const G: usize, const S: usize, const A: usize, const K: usize> {
    owner: &'a mut RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>,
    files: &'a InstalledServiceImages<'a>,
    supervisor: &'a StoppedFixtureSupervisor<'a>,
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, K, 2>
{
    pub fn stopped_fixture_recovery<'a>(
        &'a mut self,
        files: &'a InstalledServiceImages<'a>,
        supervisor: &'a StoppedFixtureSupervisor<'a>,
    ) -> Result<StoppedFixtureRecovery<'a, G, S, A, K>, ServiceGuestPairError> {
        let delivered = self.configuration().delivered();
        if delivered.isolation_override().is_some()
            || delivered.installed().map(|id| id.source())
                != Some(mrml_kernel::InstalledRecoverySource::Hosted)
        {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        let installed = self.installed_admission();
        StoppedFixtureSetting::value(installed.release().active_release())
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let roles = [
            (ObjectId(PING_DOMAIN), "org.mrml.fixture.inline-ping"),
            (ObjectId(PONG_DOMAIN), "org.mrml.fixture.inline-pong"),
        ];
        let digests = files.selected_digests(installed, roles)
            .map_err(ServiceGuestPairError::Admission)?;
        if digests != [PING, PONG] {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        Ok(StoppedFixtureRecovery {
            owner: self,
            files,
            supervisor,
        })
    }

    pub fn with_stopped_fixture_lease<
        R,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const CPU: usize,
        const READ: usize,
        const EP: usize,
        const EO: usize,
        const EM: usize,
        const EC: usize,
    >(
        &mut self,
        settings: (InstalledPairBudgetSetting, StoppedFixtureSetting),
        caps: &CapabilitySpace<READ>,
        reads: [Capability; 2],
        workload: &mut ServicePairCapacity<'_, P, O, M, C, B, V, CPU>,
        entry_pool: &mut ServicePairPool<'_, EP, EO, EM, EC>,
        files: &InstalledServiceImages<'_>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        staging: &mut [u8],
        supervisor: &StoppedFixtureSupervisor<'_>,
        visit: impl FnOnce(LeasedStoppedPair<'_, '_>) -> R,
    ) -> Result<R, ServiceGuestPairError> {
        self.stopped_fixture_recovery(files, supervisor)?.with_lease(
            settings, caps, reads, workload, entry_pool, roles, staging, visit,
        )
    }
}

impl<const G: usize, const S: usize, const A: usize, const K: usize>
    StoppedFixtureRecovery<'_, G, S, A, K>
{
    pub fn activation(&self) -> ActivatedSystemRelease {
        self.owner.installed_admission().release().active_release()
    }

    pub fn with_lease<
        R,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const CPU: usize,
        const READ: usize,
        const EP: usize,
        const EO: usize,
        const EM: usize,
        const EC: usize,
    >(
        self,
        settings: (InstalledPairBudgetSetting, StoppedFixtureSetting),
        caps: &CapabilitySpace<READ>,
        reads: [Capability; 2],
        workload: &mut ServicePairCapacity<'_, P, O, M, C, B, V, CPU>,
        entry_pool: &mut ServicePairPool<'_, EP, EO, EM, EC>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        staging: &mut [u8],
        visit: impl FnOnce(LeasedStoppedPair<'_, '_>) -> R,
    ) -> Result<R, ServiceGuestPairError> {
        let activation = self.activation();
        let Self { owner, files, supervisor } = self;
        settings
            .1
            .check(
                owner.configuration().recovered().configuration(),
                caps,
                reads[1],
                activation,
            )
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        owner.with_configured_service_pair(
            settings.0,
            caps,
            reads[0],
            workload,
            files,
            roles,
            staging,
            |pair| {
                if !pair.matches_selection(&activation, &MEMBERS) {
                    return Err(ServiceGuestPairError::RequestMismatch);
                }
                let mut pool = EntryPool {
                    pool: entry_pool,
                    held: [None; 2],
                };
                let charges = [pool.reserve(0)?, pool.reserve(1)?];
                let lease = SupervisorPairLease {
                    activation,
                    registrations: pair.reservation_ids(),
                    charges,
                    supervisor,
                };
                Ok(visit(LeasedStoppedPair {
                    pair,
                    lease: &lease,
                }))
            },
        )?
    }
}


// The value owns the withdrawal obligation as well as the exclusive ledger
// borrows it needs. Only its read-only placement identity can be lent.
#[cfg(all(test, feature = "stopped-replacement-fixture"))]
mod custody_seal {
    pub trait Sealed {
        fn completed_images(&self) -> &[crate::StoppedServiceImage<'_>; 2];
    }
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
pub(crate) trait StoppedCustody: custody_seal::Sealed {
    fn lease(&self) -> &SupervisorPairLease<'_>;
    fn check_predevice(
        &self, activation: ActivatedSystemRelease, registrations: [StoppedRegistrationIds; 2],
        supervisor_charges: [(MemoryObjectId, u64); 2],
    ) -> Result<(), ServiceGuestPairError>;

    /// Local pre-device ownership transition. Selector refusal returns the original guard.
    fn into_plan(
        self, activation: ActivatedSystemRelease, registrations: [StoppedRegistrationIds; 2],
        supervisor_charges: [(MemoryObjectId, u64); 2],
    ) -> Result<PlannedPair<Self>, (Self, ServiceGuestPairError)> where Self: Sized;
}

/// The two ordered plans remain inspectable while the issuing owner holds all
/// staging, workload RAM, supervisor RAM and both stopped vCPU reservations.
pub(crate) struct PlannedPair<C: StoppedCustody> {
    members: [MemberSlots; 2],
    custody: C,
}

impl<C: StoppedCustody> PlannedPair<C> {
    /// Spend this plan on workload-slot preparation. Both supervisor charges
    /// remain held while the constructor borrows the original completed images.
    pub(crate) fn prepare_workloads<T, E>(self, build: impl FnOnce(CompletedStoppedWorkloads<'_>) -> Result<T, E>)
        -> Result<T, RefusedPlan<C, E>>
    {
        build(self.completed_workloads()).map_err(|error| RefusedPlan { custody: self.custody, error })
    }

    pub(crate) fn completed_workloads(&self) -> CompletedStoppedWorkloads<'_> {
        let ranges = self.members.each_ref().map(|member| member.slots[0].gpa.clone());
        CompletedStoppedWorkloads::new(self.custody.completed_images(), ranges)
    }

    /// Spend the inspection once. The visitor gets metadata only. A refusal
    /// returns a cleanup-only owner with both reservations still held.
    pub(crate) fn inspect<T, E>(self, visit: impl FnOnce(&[MemberSlots; 2]) -> Result<T, E>)
        -> Result<T, RefusedPlan<C, E>>
    {
        visit(&self.members).map_err(|error| RefusedPlan { custody: self.custody, error })
    }
}

#[must_use = "the refused pre-device inspection still holds both reservations"]
pub(crate) struct RefusedPlan<C: StoppedCustody, E> {
    custody: C,
    error: E,
}

impl<C: StoppedCustody, E> RefusedPlan<C, E> {
    pub(crate) fn lease(&self) -> &SupervisorPairLease<'_> { self.custody.lease() }

    /// No backend mapping can have been made through the planning view.
    pub(crate) fn withdraw(self) -> E {
        drop(self.custody);
        self.error
    }
}

pub(crate) struct MemberSlots {
    pub(crate) workload: StoppedRegistrationIds,
    pub(crate) supervisor: MemoryObjectId,
    /// VM-local slot index: workload, tables, executable, entry record, stacks.
    pub(crate) slots: [PlannedSlot; 5],
}

pub(crate) struct PlannedSlot {
    pub(crate) gpa: core::ops::Range<u64>,
    pub(crate) read_only: bool,
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
struct OwnedStopped<'a, F: FnOnce()> {
    // Rust drops fields in order. Scrub both slices before returning any charges.
    members: [crate::service_guest_pair::StoppedServiceImage<'a>; 2],
    lease: SupervisorPairLease<'a>,
    _withdrawal: Withdrawal<F>,
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl<F: FnOnce()> custody_seal::Sealed for OwnedStopped<'_, F> {
    fn completed_images(&self) -> &[StoppedServiceImage<'_>; 2] { &self.members }
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl<F: FnOnce()> StoppedCustody for OwnedStopped<'_, F> {
    fn lease(&self) -> &SupervisorPairLease<'_> { &self.lease }

    fn check_predevice(
        &self, activation: ActivatedSystemRelease, registrations: [StoppedRegistrationIds; 2],
        supervisor_charges: [(MemoryObjectId, u64); 2],
    ) -> Result<(), ServiceGuestPairError> {
        self.checked_slots(activation, registrations, supervisor_charges).map(drop)
    }

    fn into_plan(
        self, activation: ActivatedSystemRelease, registrations: [StoppedRegistrationIds; 2],
        supervisor_charges: [(MemoryObjectId, u64); 2],
    ) -> Result<PlannedPair<Self>, (Self, ServiceGuestPairError)> {
        match self.checked_slots(activation, registrations, supervisor_charges) {
            Ok(members) => Ok(PlannedPair { members, custody: self }),
            Err(error) => Err((self, error)),
        }
    }
}

impl<F: FnOnce()> OwnedStopped<'_, F> {
    fn checked_slots(
        &self, activation: ActivatedSystemRelease, registrations: [StoppedRegistrationIds; 2],
        supervisor_charges: [(MemoryObjectId, u64); 2],
    ) -> Result<[MemberSlots; 2], ServiceGuestPairError> {
        let fail = ServiceGuestPairError::RequestMismatch;
        if activation != self.lease.activation() || registrations != self.lease.registrations()
            || supervisor_charges != self.lease.charges()
            || supervisor_charges[0].0 == supervisor_charges[1].0
            || registrations[0].2 == registrations[1].2 {
            return Err(fail);
        }
        let staging_and_ram = [
            registrations[0].0, registrations[0].1, registrations[1].0, registrations[1].1,
        ];
        if staging_and_ram.iter().enumerate().any(|(i, id)| staging_and_ram[..i].contains(id)) {
            return Err(fail);
        }
        let plan = |i: usize| {
            let member = &self.members[i];
            let image = member.image();
            if MEMBERS[i] != (image.spec().domain(), *image.digest())
                || registrations[i] != (image.object(), member.ram(), member.vcpu())
                || image.image().len() as u64 != 3 * PAGE_SIZE || member.pages() != 3 {
                return Err(ServiceGuestPairError::RequestMismatch);
            }
            let ranges = stopped_slot_ranges(member.pages(), self.lease.supervisor().image().image_size(),
                self.lease.charges[i].pages(), &STOPPED_SLOT_BASES)
                .ok_or(ServiceGuestPairError::RequestMismatch)?;
            Ok(MemberSlots {
                workload: (image.object(), member.ram(), member.vcpu()),
                supervisor: self.lease.charges[i].object(),
                slots: [0, 1, 2, 3, 4].map(|slot| PlannedSlot {
                    read_only: slot != 4,
                    gpa: ranges[slot].clone(),
                }),
            })
        };
        Ok([plan(0)?, plan(1)?])
    }
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
const STOPPED_SLOT_BASES: [u64; 5] = [0x1000, 0x10_0000, 0x20_0000, 0x50_0000, 0x100_0000];

/// VM-local slots are assigned by array index. Each extent must end before
/// the next slot begins. This checks the plan without registering any memory.
#[cfg(all(test, feature = "stopped-replacement-fixture"))]
fn stopped_slot_ranges(
    workload: u64, supervisor_bytes: u32, charged: u64, bases: &[u64; 5],
) -> Option<[core::ops::Range<u64>; 5]> {
    let [tables, image, record, stacks] = SUPERVISOR_REGION_PAGES;
    if u64::from(supervisor_bytes) != image * PAGE_SIZE
        || charged != tables + image + record + stacks || charged > 103 {
        return None;
    }
    let mut ranges = bases.map(|base| base..base);
    let mut previous_end = 0;
    for (range, pages) in ranges.iter_mut().zip([workload, tables, image, record, stacks]) {
        if pages == 0 || range.start == 0 || range.start % PAGE_SIZE != 0 || range.start < previous_end {
            return None;
        }
        range.end = range.start.checked_add(pages.checked_mul(PAGE_SIZE)?)?;
        previous_end = range.end;
    }
    Some(ranges)
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
#[test]
fn stopped_slot_plan_refuses_overlap_and_overflow() {
    assert!(stopped_slot_ranges(3, 12288, 100, &STOPPED_SLOT_BASES).is_some());
    let mut overlap = STOPPED_SLOT_BASES;
    overlap[2] = overlap[1] + PAGE_SIZE;
    assert!(stopped_slot_ranges(3, 12288, 100, &overlap).is_none());
    let mut overflow = STOPPED_SLOT_BASES;
    overflow[4] = u64::MAX - (PAGE_SIZE - 1);
    assert!(stopped_slot_ranges(3, 12288, 100, &overflow).is_none());
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
struct Withdrawal<F: FnOnce()>(Option<F>);

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl<F: FnOnce()> Drop for Withdrawal<F> {
    fn drop(&mut self) {
        if let Some(release) = self.0.take() { release(); }
    }
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
impl<'a, const G: usize, const S: usize, const A: usize, const K: usize>
    StoppedFixtureRecovery<'a, G, S, A, K>
{
    pub(crate) fn reserve_owned<'p: 'a, 'e: 'a, const READ: usize,
        const P: usize, const O: usize, const M: usize, const C: usize,
        const B: usize, const V: usize, const CPU: usize,
        const EP: usize, const EO: usize, const EM: usize, const EC: usize>(
        self, selected: ActivatedSystemRelease, caps: &CapabilitySpace<READ>, reads: [Capability; 2],
        capacity: &'a mut ServicePairCapacity<'p, P, O, M, C, B, V, CPU>,
        entries: &'a mut ServicePairPool<'e, EP, EO, EM, EC>,
        roles: [(TotalServicePreparationBinding, &str); 2], staging: &'a mut [u8],
    ) -> Result<impl StoppedCustody + 'a, ServiceGuestPairError> {
        use crate::service_guest_pair::WorkloadWithdrawal;
        let Self { owner, files, supervisor } = self;
        let admission = owner.installed_admission();
        if admission.release().active_release() != selected || admission.policy() != owner.policy() {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        let config = owner.configuration().recovered().configuration();
        StoppedFixtureSetting(SettingId::new(6).unwrap()).check(config, caps, reads[1], selected)
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let budgets = InstalledPairBudgetSetting(SettingId::new(5).unwrap()).read(config, caps, reads[0], selected)
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let request = crate::ServicePairProvisionRequest {
            activation: selected, policy: owner.policy(), domains: budgets,
        };
        let members = request.check_images(owner, files, roles)?;
        for (member, (domain, digest)) in members.iter().zip(MEMBERS) {
            if member.binding.domain() != domain || member.image.artifact().digest() != &digest
                || member.stopped_image_pages_per_copy() != 3 {
                return Err(ServiceGuestPairError::RequestMismatch);
            }
        }
        let cpu = &mut capacity.cpu;
        let issuer = capacity.cpu_issuer;
        issuer.authorize(cpu.capability, Rights::ALLOCATE.union(Rights::CONTROL))
            .map_err(|e| ServiceGuestPairError::Cpu(mrml_kernel::CpuResourceError::Capability(e)))?;
        let usage = cpu.table.usage(cpu.budget, cpu.capability, issuer).map_err(ServiceGuestPairError::Cpu)?;
        if usage.runtime_period_start_micros().is_some() || usage.active_reservations() != 0 {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        let images = owner.prepare_pair_images(members, &mut capacity.memory, staging)
            .map_err(ServiceGuestPairError::Admission)?;
        let mut entry = EntryPool { pool: entries, held: [None; 2] };
        let charges = [entry.reserve(0)?, entry.reserve(1)?];
        let (mut staging_guard, images) = images.into_retained();
        let staging_objects = images.each_ref().map(|image| image.object());
        let (workload, members) = WorkloadWithdrawal::reserve(images, staging_guard.pool(), cpu, issuer)?;
        let registrations = workload.registrations(staging_objects);
        let expected_charges = entry.held.each_ref().map(|held| (
            held.as_ref().expect("both supervisor charges held").0,
            SUPERVISOR_REGION_PAGES.iter().sum(),
        ));
        let guard = OwnedStopped {
            members,
            lease: SupervisorPairLease { activation: selected, registrations, charges, supervisor },
            _withdrawal: Withdrawal(Some(move || {
                drop(entry);
                workload.withdraw(staging_guard.pool(), cpu, issuer);
                drop(staging_guard);
            })),
        };
        guard.check_predevice(selected, registrations, expected_charges)?;
        Ok(guard)
    }
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
#[path = "stopped_fixture_host_journal.rs"]
pub(crate) mod host_journal;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
#[path = "stopped_budget_tests.rs"]
mod stopped_budget_tests;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
#[path = "stopped_inventory.rs"]
pub(crate) mod stopped_inventory;
