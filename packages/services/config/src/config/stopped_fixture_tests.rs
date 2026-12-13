#[cfg(feature = "stopped-replacement-fixture")]
#[path = "stopped_read_checkpoint.rs"]
mod stopped_read_checkpoint;

// Private fixture roots describe the parent's accounting selection. Only the
// authenticated worker can dispatch a journal transaction or request a loan.
fn with_signed_fixture_startup<R>(
    service: &std::path::Path,
    boot: &std::path::Path,
    visit: impl FnOnce(
        hosted_recovery_probe::tests::FixtureOwner<'_>,
        &crate::stopped_fixture::StoppedFixtureSupervisor<'_>,
        [(TotalServicePreparationBinding, &'static str); 2],
    ) -> R,
) -> R {
    use crate::stopped_fixture::StoppedFixtureSupervisor;
    use mrml_crypto::Sha3_512;
    use std::fs;
    let manifest = fs::read(boot.join("boot.mrs")).unwrap();
    let package = fs::read(boot.join("kernel.mrp")).unwrap();
    let mut scratch = vec![0; 256 * 1024];
    assert!(StoppedFixtureSupervisor::verify(&manifest, &manifest, &mut scratch).is_err());
    let verified = StoppedFixtureSupervisor::verify(&manifest, &package, &mut scratch).unwrap();
    let release = fs::read(service.join("system.mrs")).unwrap();
    let signer = Sha3_512::digest(&fs::read(service.join("release.public")).unwrap());
    let [ping, pong] = ["ping.signed", "pong.signed"].map(|p| fs::read(service.join(p)).unwrap());
    let roots = ["ping.public", "pong.public"].map(|p| {
        TrustRoot::new(
            ArtifactKind::ServiceImage,
            Sha3_512::digest(&fs::read(service.join(p)).unwrap()),
            1,
        )
    });
    let mut po = vec![0; ping.len()];
    let mut qo = vec![0; pong.len()];
    let inputs = [
        hosted_recovery_probe::HostedInstalledService {
            signed_bytes: &ping,
            root: &roots[0],
            output: &mut po,
        },
        hosted_recovery_probe::HostedInstalledService {
            signed_bytes: &pong,
            root: &roots[1],
            output: &mut qo,
        },
    ];
    let domains = [
        hosted_recovery_probe::HOSTED_TOTAL_COMPONENT_DOMAIN,
        hosted_recovery_probe::HOSTED_TOTAL_SECONDARY_DOMAIN,
    ];
    let budget = domains.map(|domain| ServiceDomainResources {
        domain,
        vcpus: 1,
        total_pages: 6,
    });
    let (handoff, n) = hosted_handoff_with_override(8, Some([0x51; 16]), 14, None);
    let handoff = BootHandoff::decode(&handoff[..n], |_| {}).unwrap();
    let recovered = hosted_recovery_probe::tests::recover_signed_fixture_owner(
        &handoff, &release, &signer, inputs, budget, &verified,
    )
    .unwrap();
    let roles = hosted_recovery_probe::tests::signed_stopped_read_roles();
    visit(recovered, &verified, roles)
}

#[test]
#[ignore = "requires the approved public stopped fixture"]
fn signed_stopped_supervisor_pair_charges_and_unwinds() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    with_signed_fixture_startup(
        &dir("MRML_STOPPED_PING_PONG_FIXTURE"),
        &dir("MRML_STOPPED_SIGNED_BOOT"),
        check_signed_supervisor_pair,
    );
}

fn check_signed_supervisor_pair(
    recovered: hosted_recovery_probe::tests::FixtureOwner<'_>,
    verified: &crate::stopped_fixture::StoppedFixtureSupervisor<'_>,
    roles: [(TotalServicePreparationBinding, &'static str); 2],
) {
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable};
    #[cfg(not(feature = "stopped-replacement-fixture"))]
    use crate::stopped_fixture::StoppedFixtureSetting;
    #[cfg(not(feature = "stopped-replacement-fixture"))]
    let (mut owner, images) = recovered;
    #[cfg(not(feature = "stopped-replacement-fixture"))]
    let (expected_activation, workload, setting, policy_caps, reads) = {
        let expected_activation = owner.installed_admission().release().active_release();
        let workload = InstalledPairBudgetSetting(SettingId::new(5).unwrap());
        let setting = StoppedFixtureSetting(SettingId::new(6).unwrap());
        let mut policy_caps = CapabilitySpace::<2>::new();
        let reads = [
            InstalledPairBudgetSetting::OBJECT,
            StoppedFixtureSetting::OBJECT,
        ]
        .map(|id| policy_caps.insert(id, Rights::READ).unwrap());
        (expected_activation, workload, setting, policy_caps, reads)
    };
    #[cfg(feature = "stopped-replacement-fixture")]
    let mut owner = recovered;
    #[cfg(feature = "stopped-replacement-fixture")]
    let domains = roles.map(|(binding, _)| binding.domain());
    #[cfg(feature = "stopped-replacement-fixture")]
    let expected_activation = owner.activation();
    let rights = Rights::ALLOCATE
        .union(Rights::CONTROL)
        .union(Rights::INSPECT);
    let mut wcaps = CapabilitySpace::<6>::new();
    let mut wledger = MemoryPoolTable::<1, 4, 1>::new(101).unwrap();
    let wp = wledger.create_root(12, 1, 0, rights, &mut wcaps).unwrap();
    let mut ecaps = CapabilitySpace::<5>::new();
    let mut entries = MemoryPoolTable::<2, 3, 1>::new(102).unwrap();
    let ep = entries.create_root(206, 1, 0, rights, &mut ecaps).unwrap();
    let short = entries.create_root(199, 1, 0, rights, &mut ecaps).unwrap();
    let mut ccaps = CapabilitySpace::<1>::new();
    let mut cpu = CpuBudgetTable::<1, 2>::new(103).unwrap();
    let cp = cpu
        .create_root(CpuBudgetSpec::new(2, 1000, 1000, 1, 1).unwrap(), &mut ccaps)
        .unwrap();
    let mut staging = vec![0; 6 * 4096];
    let mut last: Option<[crate::stopped_fixture::StoppedRegistrationIds; 2]> = None;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Case {
        PolicyMismatch,
        ShortPool,
        WrongRole,
        Success,
        WrongRegistration,
        StaleRegistration,
        SecondBind,
    }
    use Case::*;
    for mode in [
        PolicyMismatch,
        ShortPool,
        WrongRole,
        Success,
        WrongRegistration,
        StaleRegistration,
        SecondBind,
        Success,
    ] {
        let pool = if mode == ShortPool { short } else { ep };
        #[cfg(not(feature = "stopped-replacement-fixture"))]
        let read = if mode == PolicyMismatch {
            [reads[0], reads[0]]
        } else {
            reads
        };
        let mut capacity = ServicePairCapacity {
            memory: ServicePairPool {
                ledger: &mut wledger,
                pool: wp.0,
                allocate: wp.1,
                capabilities: &mut wcaps,
            },
            cpu: ServiceGuestCpuBudget {
                table: &mut cpu,
                budget: cp.0,
                capability: cp.1,
            },
            cpu_issuer: &ccaps,
        };
        let mut entry_pool = ServicePairPool {
            ledger: &mut entries,
            pool: pool.0,
            allocate: pool.1,
            capabilities: &mut ecaps,
        };
        let selected = if mode == WrongRole {
            [roles[1], roles[0]]
        } else {
            roles
        };
        let mut visited = false;
        let inspect = |pair: crate::stopped_fixture::LeasedStoppedPair<'_, '_>| {
            visited = true;
            let lease = pair.lease();
            #[cfg(feature = "stopped-replacement-fixture")]
            if mode == Success {
                crate::hosted_recovery_probe::broker_fixture::placement::check_signed_exchange(
                    lease, expected_activation,
                );
            }
            let charges = lease.charges();
            assert_eq!(charges.map(|c| c.1), [100, 100]);
            assert_ne!(charges[0].0, charges[1].0);
            let ids = lease.registrations();
            assert_eq!(lease.activation(), expected_activation);
            assert_ne!(ids[0].0, ids[1].0);
            assert_ne!(ids[0].1, ids[1].1);
            assert_ne!(ids[0].2, ids[1].2);
            let prior = last;
            if let Some(before) = prior {
                assert_ne!(ids, before);
            }
            last = Some(ids);
            let calls = core::cell::Cell::new(0);
            let bound = core::cell::Cell::new(0);
            struct Member<'a>(&'a core::cell::Cell<usize>);
            impl Drop for Member<'_> {
                fn drop(&mut self) {
                    self.0.set(self.0.get() - 1);
                }
            }
            let r = pair.with_registrations(
                |m| m.into_stopped_image().map_err(|_| ()),
                |m| {
                    if mode == WrongRegistration && m.vcpu() == ids[1].2 {
                        return ids[0];
                    }
                    if mode == StaleRegistration && m.vcpu() == ids[1].2 {
                        return prior.unwrap()[1];
                    }
                    (m.image().object(), m.ram(), m.vcpu())
                },
                |m, lease| {
                    let i = calls.get();
                    calls.set(i + 1);
                    let image = m.image();
                    let digest = *image.digest();
                    let domain = image.spec().domain();
                    let record = lease.record(i, digest, domain).unwrap();
                    assert_eq!(&record[..8], b"MRMLSPP1");
                    assert_eq!(&record[72..136], &digest);
                    assert_eq!(&record[304..308], &m.ram().generation().to_le_bytes());
                    assert_eq!(&record[308..312], &m.vcpu().generation().to_le_bytes());
                    assert!(lease.record(1 - i, digest, domain).is_none());
                    if mode == SecondBind && i == 1 {
                        return Err(());
                    }
                    bound.set(bound.get() + 1);
                    assert_eq!(m.pages(), 3);
                    Ok(Member(&bound))
                },
                || (),
                |mut held| {
                    assert_eq!(bound.get(), 2);
                    assert!(held.withdraw());
                    assert!(!held.withdraw());
                },
            );
            assert_eq!(bound.get(), 0);
            assert_eq!(
                calls.get(),
                if matches!(mode, WrongRegistration | StaleRegistration) {
                    0
                } else {
                    2
                }
            );
            r
        };
        #[cfg(not(feature = "stopped-replacement-fixture"))]
        let result = owner.stopped_fixture_recovery(&images, &verified).unwrap().with_lease(
            (workload, setting), &policy_caps, read, &mut capacity, &mut entry_pool, selected,
            &mut staging, inspect,
        );
        #[cfg(feature = "stopped-replacement-fixture")]
        let result = {
            let activation = if mode == PolicyMismatch {
                let g = expected_activation.generation();
                mrml_package_format::ActivatedSystemRelease::new(
                    mrml_package_format::ActivatedSystemGeneration::new(
                        g.generation(), *g.generation_digest(), *g.interface_catalog_digest(),
                        g.activation_sequence() + 1, g.source_object(), g.source_generation(),
                    ).unwrap(), expected_activation.release(),
                )
            } else { expected_activation };
            owner.with_lease(activation, &verified, &mut capacity, &mut entry_pool,
                selected, &mut staging, inspect)
        };
        assert_eq!(
            visited,
            !matches!(mode, PolicyMismatch | ShortPool | WrongRole)
        );
        match mode {
            #[cfg(feature = "stopped-replacement-fixture")]
            PolicyMismatch => assert_eq!(result, Err(ServiceGuestPairError::RequestMismatch)),
            #[cfg(not(feature = "stopped-replacement-fixture"))]
            PolicyMismatch => assert!(matches!(
                result,
                Err(ServiceGuestPairError::BudgetPolicy(_))
            )),
            ShortPool => assert!(matches!(
                result,
                Err(ServiceGuestPairError::Memory(
                    MemoryResourceError::PoolExhausted
                ))
            )),
            WrongRole => assert!(result.is_err()),
            WrongRegistration | StaleRegistration | SecondBind => assert_eq!(result, Ok(Err(()))),
            Success => assert_eq!(result, Ok(Ok(()))),
        }
        assert_eq!(
            entries
                .usage(pool.0, pool.1, &ecaps)
                .unwrap()
                .object_pages(),
            0
        );
        assert_eq!(wledger.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 0);
        let usage = cpu.usage(cp.0, cp.1, &ccaps).unwrap();
        assert_eq!(
            (
                usage.in_flight_slices(),
                usage.consumed_runtime_micros(),
                usage.reserved_parallelism()
            ),
            (0, 0, 0)
        );
    }
    #[cfg(feature = "stopped-replacement-fixture")]
    {
        // Occupy one existing workload page. After both staging allocations
        // and the first guest charge, the second guest cannot fit.
        let (occupied, release) = wledger.allocate_object(
            wp.0, wp.1, 1, MemoryBackingKind::Anonymous, Rights::CONTROL, &mut wcaps,
        ).unwrap();
        let mut attempt = |cpu: &mut CpuBudgetTable<1, 2>,
                           wledger: &mut MemoryPoolTable<1, 4, 1>, wcaps: &mut CapabilitySpace<6>,
                           selection, order, expect_visit: bool| {
            let mut capacity = ServicePairCapacity {
                memory: ServicePairPool { ledger: wledger, pool: wp.0, allocate: wp.1, capabilities: wcaps },
                cpu: ServiceGuestCpuBudget { table: cpu, budget: cp.0, capability: cp.1 },
                cpu_issuer: &ccaps,
            };
            let mut visited = false;
            let result = owner.with_stopped_workloads(selection, &verified, &mut capacity, order,
                &mut staging, |held| {
                    visited = true;
                    held.inspect(|pair| {
                        assert_eq!(pair.each_ref().map(|m| m.image().spec().domain()), domains);
                        assert_eq!(pair.each_ref().map(|m| m.pages()), [3, 3]);
                        assert_ne!(pair[0].vcpu(), pair[1].vcpu());
                        assert_ne!(pair[0].ram(), pair[1].ram());
                        assert!(!held.withdraw());
                    }).unwrap();
                    assert!(held.inspect(|_| ()).is_some());
                    assert!(held.withdraw());
                    assert!(held.inspect(|_| ()).is_none());
                    assert!(!held.withdraw());
                });
            assert_eq!(visited, expect_visit);
            let usage = cpu.usage(cp.0, cp.1, &ccaps).unwrap();
            assert_eq!(usage.active_reservations(), 0);
            assert_eq!(usage.reserved_parallelism(), 0);
            assert_eq!(usage.runtime_period_start_micros(), None);
            result
        };
        assert_eq!(attempt(&mut cpu, &mut wledger, &mut wcaps, expected_activation, roles, false),
            Err(ServiceGuestPairError::Memory(MemoryResourceError::PoolExhausted)));
        assert_eq!(wledger.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 1);
        wledger.release_object(occupied, release, &mut wcaps).unwrap();
        let g = expected_activation.generation();
        let stale = mrml_package_format::ActivatedSystemRelease::new(
            mrml_package_format::ActivatedSystemGeneration::new(
                g.generation(), *g.generation_digest(), *g.interface_catalog_digest(),
                g.activation_sequence() + 1, g.source_object(), g.source_generation(),
            ).unwrap(), expected_activation.release(),
        );
        assert_eq!(attempt(&mut cpu, &mut wledger, &mut wcaps, stale, roles, false),
            Err(ServiceGuestPairError::RequestMismatch));
        assert_eq!(attempt(&mut cpu, &mut wledger, &mut wcaps, expected_activation,
            [roles[1], roles[0]], false), Err(ServiceGuestPairError::RequestMismatch));
        attempt(&mut cpu, &mut wledger, &mut wcaps, expected_activation, roles, true).unwrap();
        assert_eq!(wledger.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 0);
        assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), 0);

        #[cfg(target_os = "linux")]
        {
            use hosted_recovery_probe::broker_fixture::placement::{StartupRequest, check_malformed_offer};
            let request = StartupRequest::checked(&mut owner, &verified).unwrap();
            check_malformed_offer(request);
            assert_eq!(cpu.usage(cp.0, cp.1, &ccaps).unwrap().active_reservations(), 0);
            assert_eq!(wledger.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 0);
            assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), 0);
        }
        let (prior, control) = entries.allocate_object(
            ep.0, ep.1, 1, MemoryBackingKind::Anonymous, Rights::CONTROL, &mut ecaps,
        ).unwrap();
        for pool in [short, ep] {
            {
                let mut capacity = ServicePairCapacity {
                    memory: ServicePairPool {
                        ledger: &mut wledger, pool: wp.0, allocate: wp.1, capabilities: &mut wcaps,
                    },
                    cpu: ServiceGuestCpuBudget { table: &mut cpu, budget: cp.0, capability: cp.1 },
                    cpu_issuer: &ccaps,
                };
                let mut entry_pool = ServicePairPool {
                    ledger: &mut entries, pool: pool.0, allocate: pool.1, capabilities: &mut ecaps,
                };
                #[cfg(target_os = "linux")]
                if pool.0 == ep.0 {
                    use hosted_recovery_probe::broker_fixture::{linux::driver::stopped, placement::Transaction};
                    match stopped::place_from_startup(&mut owner, expected_activation, &verified,
                        &mut capacity, &mut entry_pool, roles, &mut staging, Transaction::new(1).unwrap()) {
                        Err(stopped::StartupError::Owner(e)) => assert!(matches!(e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied)),
                        Err(stopped::StartupError::Reservation(e)) => panic!("unexpected reservation: {e:?}"),
                        Ok(_) => panic!("unprivileged caller acquired the fixture owner lock"),
                    }
                }
                let result = owner.reserve_for_broker(expected_activation, &verified, &mut capacity,
                    &mut entry_pool, roles, &mut staging);
                if pool.0 == short.0 {
                    assert!(matches!(result, Err(ServiceGuestPairError::Memory(
                        MemoryResourceError::PoolExhausted))));
                } else {
                    let reservation = result.unwrap();
                    let transaction = hosted_recovery_probe::broker_fixture::placement::Transaction::new(1).unwrap();
                    #[cfg(target_os = "linux")]
                    let guard = hosted_recovery_probe::broker_fixture::linux::driver::check_owned_retirement(reservation, transaction);
                    #[cfg(not(target_os = "linux"))]
                    let guard = hosted_recovery_probe::ApprovedBrokerLoan::issue(reservation, transaction);
                    assert_eq!(guard.lease().activation(), expected_activation);
                    assert_eq!(guard.lease().charges().map(|(_, pages)| pages), [100, 100]);
                    #[cfg(target_os = "linux")]
                    hosted_recovery_probe::broker_fixture::placement::check_approved_exchange(&guard);
                    #[cfg(not(target_os = "linux"))]
                    {
                        assert!(guard.take_request().is_some());
                        assert!(guard.take_request().is_none());
                    }
                    drop(guard);
                }
            }
            assert_eq!(entries.usage(short.0, short.1, &ecaps).unwrap().object_pages(), 0);
            assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), 1);
            assert_eq!(wledger.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 0);
            let usage = cpu.usage(cp.0, cp.1, &ccaps).unwrap();
            assert_eq!(usage.active_reservations(), 0);
            assert_eq!(usage.runtime_period_start_micros(), None);
            assert!(staging.iter().all(|&byte| byte == 0));
        }
        entries.release_object(prior, control, &mut ecaps).unwrap();
        assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), 0);
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
pub enum FixtureWorkloadError<C> {
    BeforeRegistration {
        error: std::io::Error,
        recovered: RecoveredStoppedWorkloads<C>,
    },
    /// Backend custody has been resolved or remains with the cleanup owner.
    Backend(std::io::Error),
}

/// Diagnostic only. A backend error does not establish whether withdrawal
/// completed, so it must never be reported as a clean owner return.
#[cfg(feature = "stopped-replacement-fixture")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureRegistrationObservation {
    RefusedBeforeRegistration,
    BackendCustodyUnresolved,
}

#[cfg(feature = "stopped-replacement-fixture")]
impl FixtureRegistrationObservation {
    pub const fn canonical(self) -> &'static str {
        match self {
            Self::RefusedBeforeRegistration => "fixture:refused-before-registration",
            Self::BackendCustodyUnresolved => "fixture:backend-custody-unresolved",
        }
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
impl<C> FixtureWorkloadError<C> {
    pub fn observation(&self) -> FixtureRegistrationObservation {
        match self {
            Self::BeforeRegistration { .. } => FixtureRegistrationObservation::RefusedBeforeRegistration,
            Self::Backend(_) => FixtureRegistrationObservation::BackendCustodyUnresolved,
        }
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
#[test]
fn fixture_registration_observation_is_canonical_and_does_not_claim_retirement() {
    assert_eq!(FixtureRegistrationObservation::RefusedBeforeRegistration.canonical(),
        "fixture:refused-before-registration");
    let backend = FixtureWorkloadError::<()>::Backend(std::io::Error::other("unknown withdrawal"));
    assert_eq!(backend.observation(), FixtureRegistrationObservation::BackendCustodyUnresolved);
    assert_eq!(backend.observation().canonical(), "fixture:backend-custody-unresolved");
}

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
#[test]
fn original_owner_return_has_only_the_pre_registration_observation() {
    let refused = <() as FixtureWorkloadReceiver>::receive((),
        RecoveredStoppedWorkloads::new((), |_| panic!("no workload borrow"))).unwrap_err();
    assert_eq!(refused.observation(), FixtureRegistrationObservation::RefusedBeforeRegistration);
}

#[cfg(feature = "stopped-replacement-fixture")]
pub trait FixtureWorkloadReceiver {
    fn receive<C>(self, recovered: RecoveredStoppedWorkloads<C>) -> Result<(), FixtureWorkloadError<C>>;
}

#[cfg(feature = "stopped-replacement-fixture")]
impl FixtureWorkloadReceiver for () {
    fn receive<C>(self, recovered: RecoveredStoppedWorkloads<C>) -> Result<(), FixtureWorkloadError<C>> {
        Err(FixtureWorkloadError::BeforeRegistration {
            error: std::io::Error::other("no registration receiver selected"),
            recovered,
        })
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
enum ParentPlacement<R = ()> {
    InspectTaskEntries,
    InspectTaskPages,
    InspectQueueAliases,
    CheckAccounting,
    #[cfg(target_os = "linux")]
    FileStartup { refuse: bool },
    PrepareWorkloads { constructor: fn(CompletedStoppedWorkloads<'_>, bool) -> Result<(), ()>, refuse: bool },
    InspectPlan { refuse: bool, #[cfg(not(target_os = "linux"))] _receiver: core::marker::PhantomData<R> },
    #[cfg(target_os = "linux")]
    Exchange(hosted_recovery_probe::broker_fixture::linux::driver::stopped::FixturePlacementOwner),
    #[cfg(target_os = "linux")]
    Register(hosted_recovery_probe::broker_fixture::linux::driver::stopped::FixturePlacementOwner, R),
}

// All roots and registrations are local to this fixture invocation. The
// independently recovered worker must still verify its own Config READs and
// checkpoint before the single-use loan can be consumed.
#[cfg(feature = "stopped-replacement-fixture")]
fn exercise_fixture_parent<R: FixtureWorkloadReceiver>(service: &std::path::Path, boot: &std::path::Path, mode: ParentPlacement<R>) {
    use crate::stopped_fixture::{StoppedCustody, StoppedFixtureSetting};
    use hosted_recovery_probe::broker_fixture::operation::BINDING;
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable};
    const PUBLIC_INPUTS: &str = include_str!("../../tests/fixtures/stopped-ping-pong/SHA256SUMS");
    for name in ["system.mrs", "release.public", "ping.public", "pong.public", "ping.signed", "pong.signed"] {
        let mut rows = PUBLIC_INPUTS.lines().filter_map(|line| line.split_once("  "))
            .filter(|(_, file)| *file == name);
        let (pin, _) = rows.next().expect("missing signed fixture input pin");
        assert!(rows.next().is_none());
        let digest = mrml_crypto::Sha256::digest(&std::fs::read(service.join(name)).unwrap());
        assert_eq!(pin.len(), 64);
        for (i, byte) in digest.iter().enumerate() {
            assert_eq!(*byte, u8::from_str_radix(&pin[i*2..i*2+2], 16).unwrap());
        }
    }
    with_signed_fixture_startup(service, boot, |mut startup, supervisor, roles| {
        let selected = startup.activation();
        assert_eq!(StoppedFixtureSetting::value(selected).unwrap().as_bytes(), BINDING);
        let rights = Rights::ALLOCATE.union(Rights::CONTROL).union(Rights::INSPECT);
        let mut wcaps = CapabilitySpace::<6>::new();
        let mut workload = MemoryPoolTable::<1, 4, 1>::new(101).unwrap();
        let wp = workload.create_root(12, 1, 0, rights, &mut wcaps).unwrap();
        let mut ecaps = CapabilitySpace::<5>::new();
        const PRIVATE_LEDGER: u16 = 102;
        let mut entries = MemoryPoolTable::<1, 3, 1>::new(PRIVATE_LEDGER).unwrap();
        let ep = entries.create_root(206, 1, 0, rights, &mut ecaps).unwrap();
        let mut ccaps = CapabilitySpace::<1>::new();
        let mut cpu = CpuBudgetTable::<1, 2>::new(103).unwrap();
        let cp = cpu.create_root(CpuBudgetSpec::new(2, 1000, 1000, 1, 1).unwrap(), &mut ccaps).unwrap();
        #[repr(align(4096))]
        struct Staging([u8; 6 * 4096]);
        let mut storage = std::boxed::Box::new(Staging([0; 6 * 4096]));
        let mut staging = &mut storage.0[..];
        let layouts = matches!(mode, ParentPlacement::InspectTaskPages | ParentPlacement::InspectQueueAliases)
            .then(|| startup.fixture_image_layouts(roles).unwrap());
        let mut exchange = Some(mode);
        // Seven occupied pages leave room for the first supervisor only.
        let check_rollback = matches!(exchange, Some(ParentPlacement::CheckAccounting));
        let mut retired = None;
        // A second ordinary reservation reuses the same pools with fresh generations.
        enum Attempt { BusyCpu, ShortSupervisor, ShortWorkload, CaptureGeneration, Complete }
        let attempts: &[Attempt] = if check_rollback {
            &[Attempt::BusyCpu, Attempt::ShortSupervisor, Attempt::ShortWorkload, Attempt::CaptureGeneration, Attempt::Complete]
        } else if matches!(exchange, Some(ParentPlacement::InspectQueueAliases)) {
            &[Attempt::CaptureGeneration, Attempt::Complete]
        } else {
            &[Attempt::Complete]
        };
        for attempt in attempts {
            let prior_cpu = if matches!(attempt, Attempt::BusyCpu) {
                staging.fill(0xa5);
                Some(cpu.reserve_vcpus(cp.0, cp.1, roles[0].0.domain(), 1, &ccaps).unwrap())
            } else {
                None
            };
            let prior_workload = matches!(attempt, Attempt::ShortWorkload).then(|| workload.allocate_object(
                wp.0, wp.1, 1, MemoryBackingKind::Anonymous, Rights::CONTROL, &mut wcaps,
            ).unwrap());
            let existing = matches!(attempt, Attempt::ShortSupervisor).then(|| entries.allocate_object(
                ep.0, ep.1, 7, MemoryBackingKind::Anonymous, Rights::CONTROL, &mut ecaps,
            ).unwrap());
            {
                let mut capacity = ServicePairCapacity {
                    memory: ServicePairPool { ledger: &mut workload, pool: wp.0, allocate: wp.1, capabilities: &mut wcaps },
                    cpu: ServiceGuestCpuBudget { table: &mut cpu, budget: cp.0, capability: cp.1 },
                    cpu_issuer: &ccaps,
                };
                let mut supervisor_pool = ServicePairPool {
                    ledger: &mut entries, pool: ep.0, allocate: ep.1, capabilities: &mut ecaps,
                };
                let guard = startup.reserve_for_broker(selected, supervisor, &mut capacity,
                    &mut supervisor_pool, roles, &mut staging);
                if prior_cpu.is_some() {
                    assert!(matches!(guard, Err(ServiceGuestPairError::RequestMismatch)));
                } else if existing.is_some() || prior_workload.is_some() {
                    assert!(matches!(guard, Err(ServiceGuestPairError::Memory(MemoryResourceError::PoolExhausted))));
                } else {
                    let guard = guard.unwrap();
                    let lease = guard.lease();
                    assert_eq!(lease.activation(), selected);
                    assert_eq!(lease.charges().map(|(_, pages)| pages), [100, 100]);
                    let [a, b] = lease.registrations();
                    assert!(a.0 != b.0 && a.1 != b.1 && a.2 != b.2);
                    let charges = lease.charges();
                    if check_rollback {
                        let refuse = Err(ServiceGuestPairError::RequestMismatch);
                        assert_eq!(guard.check_predevice(selected, [b, a], charges), refuse);
                        assert_eq!(guard.check_predevice(selected, [a, b], [charges[1], charges[0]]), refuse);
                        let g = selected.generation();
                        let next = mrml_package_format::ActivatedSystemGeneration::new(
                            g.generation(), *g.generation_digest(), *g.interface_catalog_digest(),
                            g.activation_sequence() + 1, g.source_object(), g.source_generation(),
                        ).unwrap();
                        let wrong = mrml_package_format::ActivatedSystemRelease::new(next, selected.release());
                        assert_eq!(guard.check_predevice(wrong, [a, b], charges), refuse);
                        if let Some((old_registrations, old_charges)) = retired {
                            assert_eq!(guard.check_predevice(selected, old_registrations, charges), refuse);
                            assert_eq!(guard.check_predevice(selected, [a, b], old_charges), refuse);
                        }
                        assert_eq!(guard.check_predevice(selected, [a, b], charges), Ok(()));
                    }
                    if matches!(attempt, Attempt::CaptureGeneration) {
                        retired = Some(([a, b], charges));
                    } else {
                        match exchange.take().unwrap() {
                            ParentPlacement::CheckAccounting => drop(guard),
                            #[cfg(target_os = "linux")]
                            ParentPlacement::FileStartup { refuse } => {
                                use hosted_recovery_probe::broker_fixture::linux::driver::stopped::exercise_file_startup;
                                let ((loan, _lock), result) = exercise_file_startup(guard, refuse).ok().unwrap();
                                result.unwrap();
                                assert!(loan.take_request().is_none());
                                drop(loan);
                            }
                            ParentPlacement::InspectQueueAliases => {
                                crate::stopped_local_outcome::image_pages::queue_alias::check(
                                    &guard,
                                    selected,
                                    [a, b],
                                    layouts.as_ref().unwrap(),
                                    |[ping, pong]| {
                                        assert_eq!(ping.queue(), pong.queue());
                                        assert_ne!(ping.reservation, pong.reservation);
                                        assert_ne!(ping.root, pong.root);
                                        crate::stopped_fixture::stopped_inventory::compare_fixture_inventory(
                                            selected, [a, b], retired.unwrap().0, PRIVATE_LEDGER, charges, &[ping, pong],
                                        );
                                    },
                                );
                            }
                            ParentPlacement::InspectTaskPages => {
                                crate::stopped_local_outcome::image_pages::check_pair(
                                    &guard, selected, [a, b], layouts.as_ref().unwrap(),
                                );
                            }
                            ParentPlacement::InspectTaskEntries => {
                                crate::stopped_local_outcome::blocked_entry::check_signed_pair(
                                    &guard, selected, [a, b],
                                );
                            }
                            ParentPlacement::PrepareWorkloads { constructor, refuse } => {
                                let plan = guard.into_plan(selected, [a, b], charges).ok().unwrap();
                                let result = plan.prepare_workloads(|input| constructor(input, refuse));
                                match result {
                                    Ok(()) => assert!(!refuse),
                                    Err(held) => {
                                        assert!(refuse);
                                        assert_eq!(held.lease().registrations(), [a, b]);
                                        assert_eq!(held.lease().charges(), charges);
                                        held.withdraw();
                                    }
                                }
                            }
                            ParentPlacement::InspectPlan { refuse, .. } => {
                                // A local selection mismatch can return the unspent owner
                                // because neither member has left its original custody.
                                let (guard, error) = guard.into_plan(selected, [b, a], charges)
                                    .err().expect("swapped selector refused");
                                assert_eq!(error, ServiceGuestPairError::RequestMismatch);
                                let plan = guard.into_plan(selected, [a, b], charges)
                                    .ok().expect("original ordered owner accepted");
                                let inspected = plan.inspect(|members| {
                                    for (i, member) in members.iter().enumerate() {
                                        assert_eq!(member.workload, [a, b][i]);
                                        assert_eq!(member.supervisor, charges[i].0);
                                        assert_eq!(member.slots.each_ref().map(|s| s.gpa.clone()), [
                                            0x1000..0x4000, 0x100000..0x120000, 0x200000..0x203000,
                                            0x500000..0x501000, 0x1000000..0x1040000,
                                        ]);
                                        assert_eq!(member.slots.each_ref().map(|s| s.read_only),
                                            [true, true, true, true, false]);
                                    }
                                    if refuse { Err("inspection refused") } else { Ok(()) }
                                });
                                match inspected {
                                    Ok(()) => assert!(!refuse),
                                    Err(retained) => {
                                        assert!(refuse);
                                        assert_eq!(retained.lease().registrations(), [a, b]);
                                        assert_eq!(retained.lease().charges(), charges);
                                        assert_eq!(retained.withdraw(), "inspection refused");
                                    }
                                }
                                // The common epilogue checks both sets of charges and staging.
                            }
                            #[cfg(target_os = "linux")]
                            ParentPlacement::Exchange(owner) => owner.place(guard).unwrap(),
                            #[cfg(target_os = "linux")]
                            ParentPlacement::Register(owner, receiver) => owner.register(guard, receiver).unwrap(),
                        }
                    }
                }
            }
            assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), if existing.is_some() { 7 } else { 0 });
            if let Some((object, control)) = existing {
                entries.release_object(object, control, &mut ecaps).unwrap();
            }
            assert_eq!(entries.usage(ep.0, ep.1, &ecaps).unwrap().object_pages(), 0);
            if let Some((object, control)) = prior_workload {
                assert_eq!(workload.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 1);
                workload.release_object(object, control, &mut wcaps).unwrap();
            }
            assert_eq!(workload.usage(wp.0, wp.1, &wcaps).unwrap().object_pages(), 0);
            if let Some(reservation) = prior_cpu {
                let usage = cpu.usage(cp.0, cp.1, &ccaps).unwrap();
                assert_eq!(usage.active_reservations(), 1);
                assert_eq!(usage.reserved_parallelism(), 1);
                assert_eq!(usage.runtime_period_start_micros(), None);
                assert!(staging.iter().all(|&byte| byte == 0xa5));
                assert_eq!(cpu.release_vcpus(reservation, cp.1, &ccaps).unwrap(), 1);
            } else {
                assert!(staging.iter().all(|&byte| byte == 0));
            }
            let usage = cpu.usage(cp.0, cp.1, &ccaps).unwrap();
            assert_eq!(usage.active_reservations(), 0);
            assert_eq!(usage.runtime_period_start_micros(), None);
        }
        assert!(exchange.is_none());
    });
}

#[test]
#[ignore = "requires the pinned public stopped ping/pong fixture"]
fn signed_pair_inspects_blocked_task_entries_without_activation() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    exercise_fixture_parent::<()>(
        &dir("MRML_STOPPED_PING_PONG_FIXTURE"),
        &dir("MRML_STOPPED_SIGNED_BOOT"),
        ParentPlacement::InspectTaskEntries,
    );
}

#[test]
#[ignore = "requires the pinned public stopped ping/pong fixture"]
fn signed_pair_checks_committed_blocked_image_pages() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    exercise_fixture_parent::<()>(
        &dir("MRML_STOPPED_PING_PONG_FIXTURE"), &dir("MRML_STOPPED_SIGNED_BOOT"),
        ParentPlacement::InspectTaskPages,
    );
}

#[test]
#[ignore = "requires the pinned public stopped ping/pong fixture"]
fn signed_pair_installs_and_withdraws_blocked_queue_aliases() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    exercise_fixture_parent::<()>(
        &dir("MRML_STOPPED_PING_PONG_FIXTURE"), &dir("MRML_STOPPED_SIGNED_BOOT"),
        ParentPlacement::InspectQueueAliases,
    );
}

/// Entry for the device-free, cross-crate KVM constructor test. The constructor
/// receives only the one-use checked borrow. Each pass verifies complete cleanup.
pub fn check_completed_pair_constructor(
    public: &std::path::Path, boot: &std::path::Path,
    constructor: fn(CompletedStoppedWorkloads<'_>, bool) -> Result<(), ()>,
) {
    for refuse in [false, true] {
        exercise_fixture_parent::<()>(public, boot, ParentPlacement::PrepareWorkloads { constructor, refuse });
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
#[test]
#[ignore = "uses signed public fixture files only"]
fn fixture_parent_inspects_completed_pair_once_and_withdraws() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    for refuse in [false, true] {
        exercise_fixture_parent::<()>(&dir("MRML_STOPPED_PING_PONG_FIXTURE"), &dir("MRML_STOPPED_SIGNED_BOOT"),
            ParentPlacement::InspectPlan { refuse, #[cfg(not(target_os = "linux"))] _receiver: core::marker::PhantomData });
    }
}

#[cfg(feature = "stopped-replacement-fixture")]
#[test]
#[ignore = "uses signed public fixture files only"]
fn fixture_parent_reserves_and_rolls_back_the_signed_pair() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    exercise_fixture_parent::<()>(&dir("MRML_STOPPED_PING_PONG_FIXTURE"), &dir("MRML_STOPPED_SIGNED_BOOT"),
        ParentPlacement::CheckAccounting);
}

/// Dedicated stopped registration entry. Only the authenticated recovery path
/// can transfer its owner to the receiver. This entry does not run a guest.
#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
pub fn with_fixture_registration<R: FixtureWorkloadReceiver>(receiver: R) {
    use hosted_recovery_probe::broker_fixture::linux::driver::stopped::FixturePlacementOwner;
    let owner = FixturePlacementOwner::open().unwrap();
    let volume = std::path::Path::new("/var/lib/mrml-volume");
    exercise_fixture_parent(&volume.join("stopped-public-inputs"), &volume.join("stopped-replacement-v1"),
        ParentPlacement::Register(owner, receiver));
}

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
#[test]
#[ignore = "requires the provisioned two-identity hosted recovery fixture"]
fn fixture_parent_places_and_withdraws_after_authenticated_recovery() {
    use hosted_recovery_probe::broker_fixture::linux::driver::stopped::FixturePlacementOwner;
    let owner = FixturePlacementOwner::open().unwrap();
    let volume = std::path::Path::new("/var/lib/mrml-volume");
    exercise_fixture_parent::<()>(&volume.join("stopped-public-inputs"), &volume.join("stopped-replacement-v1"),
        ParentPlacement::Exchange(owner));
}

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
fn run_file_startup_fixture(refuse: bool) {
    let volume = std::path::Path::new("/var/lib/mrml-volume");
    exercise_fixture_parent::<()>(&volume.join("stopped-public-inputs"), &volume.join("stopped-replacement-v1"),
        ParentPlacement::FileStartup { refuse });
}

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
#[test]
#[ignore = "requires the isolated file-read owner and two worker identities"]
fn fixture_parent_authorizes_file_startup_once() { run_file_startup_fixture(false); }

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
#[test]
#[ignore = "requires the isolated file-read owner and two worker identities"]
fn fixture_parent_refuses_file_startup_and_withdraws() { run_file_startup_fixture(true); }
