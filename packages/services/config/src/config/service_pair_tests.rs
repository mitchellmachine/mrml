fn check_stopped_pair_resources<const S: usize>(
    owner: &mut RecoveredDeploymentTotalControlPlane<1, S, 2, 1, 2>,
    members: [ServicePairMember<'_, '_>; 2],
    scratch: &mut [u8],
    staging_pages: u64,
) {
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable, CpuResourceError};
    let mut caps = CapabilitySpace::<10>::new();
    let mut mem = MemoryPoolTable::<2, 4, 1>::new(83).unwrap();
    let rights = Rights::ALLOCATE
        .union(Rights::CONTROL)
        .union(Rights::INSPECT);
    let full = mem
        .create_root(2 * staging_pages, 1, 0, rights, &mut caps)
        .unwrap();
    let short = mem
        .create_root(2 * staging_pages - 1, 1, 0, rights, &mut caps)
        .unwrap();
    let mut cpu = CpuBudgetTable::<2, 2>::new(84).unwrap();
    let mut budget = |n| {
        cpu.create_root(CpuBudgetSpec::new(n, 1000, 1000, 1, 1).unwrap(), &mut caps)
            .unwrap()
    };
    let one = budget(1);
    let two = budget(2);
    let mut previous = None;
    for (memory, processors, expected, refuse_bind) in [
        (
            short,
            two,
            Some(ServiceGuestPairError::Memory(
                MemoryResourceError::PoolExhausted,
            )),
            false,
        ),
        (
            full,
            one,
            Some(ServiceGuestPairError::Cpu(
                CpuResourceError::ParallelismExhausted,
            )),
            false,
        ),
        (full, two, None, false),
        (full, two, None, true),
        (full, two, None, false),
    ] {
        let mut pool = ServicePairPool {
            ledger: &mut mem,
            pool: memory.0,
            allocate: memory.1,
            capabilities: &mut caps,
        };
        let mut budget = ServiceGuestCpuBudget {
            table: &mut cpu,
            budget: processors.0,
            capability: processors.1,
        };
        let result =
            owner.with_reserved_service_guests(members, &mut pool, &mut budget, scratch, |pair| {
                let [a, b] = pair.into_members();
                let all = [a.image().object(), a.ram(), b.image().object(), b.ram()];
                for (i, id) in all.iter().enumerate() {
                    assert!(!all[..i].contains(id));
                }
                assert_ne!(a.vcpu(), b.vcpu());
                let mut slots = [a, b];
                for (slot, member) in slots.iter_mut().zip(members) {
                    assert_eq!(slot.image().spec().domain(), member.binding.domain());
                    assert_eq!(
                        slot.claim_image_pages().unwrap(),
                        (member.image.image().image_size() as usize).div_ceil(PAGE_SIZE as usize)
                    );
                    assert!(slot.claim_image_pages().is_err());
                }
                let identities = (all, slots.map(|s| s.vcpu()));
                if refuse_bind {
                    Err(identities)
                } else {
                    Ok(identities)
                }
            });
        assert_eq!(result.as_ref().err(), expected.as_ref());
        if let Ok(bind_result) = result {
            // A consumer can refuse after both phases are claimed. The next
            // scope must recover all capacity and receive fresh identities.
            assert_eq!(bind_result.is_err(), refuse_bind);
            let (objects, slots) = bind_result.unwrap_or_else(|ids| ids);
            for id in objects {
                assert!(mem.object_backing(id).is_err());
            }
            for slot in slots {
                assert!(
                    cpu.inspect_vcpu_reservation(slot, processors.1, &caps)
                        .is_err()
                );
            }
            if let Some((old_objects, old_slots)) = previous {
                assert!(objects.into_iter().zip(old_objects).all(|(a, b)| a != b));
                assert!(slots.into_iter().zip(old_slots).all(|(a, b)| a != b));
            }
            previous = Some((objects, slots));
        }
        assert_eq!(
            mem.usage(memory.0, memory.1, &caps).unwrap().object_pages(),
            0
        );
        assert_eq!(
            cpu.usage(processors.0, processors.1, &caps)
                .unwrap()
                .reserved_parallelism(),
            0
        );
        assert!(scratch[..scratch.len() - 1].iter().all(|b| *b == 0));
        assert_eq!(owner.admission().running().count(), 0);
    }

    // Ordinary host-owned registrations expose their teardown through Drop,
    // as the native KVM owner does for vCPU, VM and private image pages.
    use core::cell::Cell;
    struct Registration<'a>(&'a Cell<usize>, ObjectId);
    impl Drop for Registration<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    enum Finish {
        Withdraw,
        EndScope,
        RefuseSecond,
        RefuseSecondAdoption,
        SwappedCpu,
        StaleRam,
    }
    let activation = owner.installed_admission().release().active_release();
    let images = members.map(|m| (m.binding.domain(), *m.image.artifact().digest()));
    let mut retired_reservations = None;
    for finish in [
        Finish::Withdraw,
        Finish::EndScope,
        Finish::RefuseSecond,
        Finish::RefuseSecondAdoption,
        Finish::SwappedCpu,
        Finish::StaleRam,
    ] {
        let live = Cell::new(0);
        let mut pool = ServicePairPool {
            ledger: &mut mem,
            pool: full.0,
            allocate: full.1,
            capabilities: &mut caps,
        };
        let mut budget = ServiceGuestCpuBudget {
            table: &mut cpu,
            budget: two.0,
            capability: two.1,
        };
        let result = owner
            .with_reserved_service_guests(members, &mut pool, &mut budget, scratch, |pair| {
                let reservations = pair.reservation_ids();
                assert!(pair.matches_selection(&activation, &images));
                assert!(!pair.matches_selection(&activation, &[images[1], images[0]]));
                let previous = retired_reservations.replace(reservations);
                if let Some(previous) = previous {
                    for (old, new) in previous.into_iter().zip(reservations) {
                        assert_ne!(old.0, new.0);
                        assert_ne!(old.1, new.1);
                        assert_ne!(old.2, new.2);
                    }
                }
                let adopted = Cell::new(0);
                let registered = pair.with_adopted_stopped_registrations(
                    |mut member| {
                        let spec = member.image().spec();
                        assert_eq!(spec.placement(), IsolationPlacement::Microvm);
                        member.claim_image_pages().unwrap();
                        if matches!(finish, Finish::RefuseSecond) && live.get() == 1 {
                            return Err(());
                        }
                        live.set(live.get() + 1);
                        let mut ids = (member.image().object(), member.ram(), member.vcpu());
                        if live.get() == 2 {
                            match finish {
                                Finish::SwappedCpu => ids.2 = reservations[0].2,
                                Finish::StaleRam => ids.1 = previous.unwrap()[1].1,
                                _ => {}
                            }
                        }
                        Ok((Registration(&live, spec.domain()), ids))
                    },
                    |registration| registration.1,
                    |(registration, _)| {
                        assert_eq!(live.get(), 2);
                        if matches!(finish, Finish::RefuseSecondAdoption) && adopted.get() == 1 {
                            return Err(());
                        }
                        adopted.set(adopted.get() + 1);
                        Ok(registration)
                    },
                    || (),
                    |mut held| {
                        assert!(matches!(finish, Finish::Withdraw | Finish::EndScope));
                        assert_eq!(live.get(), 2);
                        let reversed = [images[1], images[0]];
                        assert!(held.members_for(&activation, &reversed).is_none());
                        let active = held.members_for(&activation, &images).unwrap();
                        assert_eq!(
                            active.each_ref().map(|m| m.1),
                            members.map(|m| m.binding.domain())
                        );
                        if matches!(finish, Finish::Withdraw) {
                            assert!(held.withdraw());
                            assert!(held.members_for(&activation, &images).is_none());
                            assert_eq!(live.get(), 0);
                            assert!(!held.withdraw());
                        }
                    },
                );
                let expected_adoptions = match finish {
                    Finish::Withdraw | Finish::EndScope => 2,
                    Finish::RefuseSecondAdoption => 1,
                    Finish::RefuseSecond | Finish::SwappedCpu | Finish::StaleRam => 0,
                };
                assert_eq!(adopted.get(), expected_adoptions);
                // Backend teardown has already finished inside the Config loan.
                assert_eq!(live.get(), 0);
                registered
            })
            .unwrap();
        assert_eq!(
            result.is_err(),
            !matches!(finish, Finish::Withdraw | Finish::EndScope)
        );
        assert_eq!(mem.usage(full.0, full.1, &caps).unwrap().live_objects(), 0);
        assert_eq!(
            cpu.usage(two.0, two.1, &caps)
                .unwrap()
                .active_reservations(),
            0
        );
        assert_eq!(owner.admission().running().count(), 0);
        assert!(scratch[..scratch.len() - 1].iter().all(|b| *b == 0));
    }
}

fn check_installed_owner_provisioning<const S: usize>(
    owner: &mut RecoveredDeploymentTotalControlPlane<1, S, 2, 1, 2>,
    files: &InstalledServiceImages<'_>,
    roles: [(TotalServicePreparationBinding, &str); 2],
    scratch: &mut [u8],
) {
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable, CpuResourceError};
    use mrml_package_format::{ActivatedSystemGeneration, ActivatedSystemRelease};

    let members = files.select_members(owner, roles).unwrap();
    let domains = members.map(|member| ServiceDomainResources {
        domain: member.binding.domain(),
        vcpus: 1,
        total_pages: 2 * u64::from(member.image.image().image_size()).div_ceil(PAGE_SIZE),
    });
    let pages = domains.iter().map(|member| member.total_pages).sum::<u64>();
    let mut memory_space = CapabilitySpace::<8>::new();
    let mut cpu_space = CapabilitySpace::<3>::new();
    let empty_space = CapabilitySpace::<3>::new();
    let rights = Rights::ALLOCATE
        .union(Rights::CONTROL)
        .union(Rights::INSPECT);
    let mut mem = MemoryPoolTable::<2, 4, 1>::new(83).unwrap();
    let full = mem
        .create_root(pages, 1, 0, rights, &mut memory_space)
        .unwrap();
    let short = mem
        .create_root(pages - 1, 1, 0, rights, &mut memory_space)
        .unwrap();
    let mut cpu = CpuBudgetTable::<2, 2>::new(84).unwrap();
    let mut budget = |n| {
        cpu.create_root(
            CpuBudgetSpec::new(n, 1000, 1000, 1, 1).unwrap(),
            &mut cpu_space,
        )
        .unwrap()
    };
    let one = budget(1);
    let two = budget(2);
    let admission = owner.installed_admission();
    let activation = admission.release().active_release();
    let policy = admission.policy();
    let generation = activation.generation();
    let stale = ActivatedSystemRelease::new(
        ActivatedSystemGeneration::new(
            generation.generation(),
            *generation.generation_digest(),
            *generation.interface_catalog_digest(),
            generation.activation_sequence() + 1,
            generation.source_object(),
            generation.source_generation(),
        )
        .unwrap(),
        activation.release(),
    );
    hosted_recovery_probe::tests::check_config_only_owner_pair_refusal(
        owner, &ServicePairProvisionRequest { activation, policy, domains }, roles,
    );
    // Preflight uses no capacity ledgers. Provisioning below rechecks the request
    // and refuses absent grants even after a successful image inspection.
    let inspect = |policy, activation, roles| {
        ServicePairProvisionRequest { activation, policy, domains }
            .check_images(owner, files, roles)
            .map(|pair| pair.map(|m| (m.binding.domain(), m.stopped_image_pages_per_copy())))
    };
    assert_eq!(inspect(policy, activation, roles).unwrap(),
               domains.map(|d| (d.domain, d.total_pages / 2)));
    assert_eq!(inspect(policy, stale, roles), Err(ServiceGuestPairError::RequestMismatch));
    let mut stale_policy = policy;
    stale_policy.configuration_revision += 1;
    assert_eq!(inspect(stale_policy, activation, roles), Err(ServiceGuestPairError::RequestMismatch));
    stale_policy = policy;
    stale_policy.recovery_root_generation += 1;
    assert_eq!(inspect(stale_policy, activation, roles), Err(ServiceGuestPairError::RequestMismatch));
    assert_eq!(inspect(policy, activation, [roles[1], roles[0]]), Err(ServiceGuestPairError::RequestMismatch));

    let mut previous = None;
    let mut provision = |activation,
                         domains,
                         memory: (MemoryPoolId, Capability),
                         processors: (mrml_kernel::CpuBudgetId, Capability),
                         issuer: &CapabilitySpace<3>| {
        let mut visited = false;
        let mut capacity = ServicePairCapacity {
            memory: ServicePairPool {
                ledger: &mut mem,
                pool: memory.0,
                allocate: memory.1,
                capabilities: &mut memory_space,
            },
            cpu: ServiceGuestCpuBudget {
                table: &mut cpu,
                budget: processors.0,
                capability: processors.1,
            },
            cpu_issuer: issuer,
        };
        let result = capacity.with_provisioned_installed_pair(
            owner,
            ServicePairProvisionRequest {
                activation,
                policy,
                domains,
            },
            files,
            roles,
            scratch,
            |pair| {
                visited = true;
                let mut pair = pair.into_members();
                for (slot, request) in pair.iter_mut().zip(domains) {
                    assert_eq!(slot.image().spec().domain(), request.domain);
                    assert_eq!(
                        slot.claim_image_pages().unwrap() as u64 * 2,
                        request.total_pages
                    );
                }
                (pair.each_ref().map(|s| s.ram()), pair.map(|s| s.vcpu()))
            },
        );
        assert_eq!(visited, result.is_ok());
        if let Ok((objects, slots)) = &result {
            assert_ne!(objects[0], objects[1]);
            assert_ne!(slots[0], slots[1]);
            for object in objects {
                assert!(mem.object_backing(*object).is_err());
            }
            for slot in slots {
                assert!(
                    cpu.inspect_vcpu_reservation(*slot, processors.1, &cpu_space)
                        .is_err()
                );
            }
            if let Some((old_objects, old_slots)) = previous {
                assert!(objects.iter().zip(old_objects).all(|(id, old)| *id != old));
                assert!(slots.iter().zip(old_slots).all(|(id, old)| *id != old));
            }
            previous = Some((*objects, *slots));
        }
        let usage = mem.usage(memory.0, memory.1, &memory_space).unwrap();
        assert_eq!(usage.object_pages(), 0);
        assert_eq!(usage.live_objects(), 0);
        assert_eq!(
            cpu.usage(processors.0, processors.1, &cpu_space)
                .unwrap()
                .reserved_parallelism(),
            0
        );
        assert_eq!(owner.admission().running().count(), 0);
        result.map(|_| ())
    };

    assert_eq!(
        provision(stale, domains, full, two, &cpu_space),
        Err(ServiceGuestPairError::RequestMismatch)
    );
    let mut mismatch = domains;
    mismatch.swap(0, 1);
    assert_eq!(
        provision(activation, mismatch, full, two, &cpu_space),
        Err(ServiceGuestPairError::RequestMismatch)
    );
    mismatch = domains;
    mismatch[1].total_pages -= 1;
    assert_eq!(
        provision(activation, mismatch, full, two, &cpu_space),
        Err(ServiceGuestPairError::RequestMismatch)
    );
    mismatch = domains;
    mismatch[1].vcpus = 2;
    assert_eq!(
        provision(activation, mismatch, full, two, &cpu_space),
        Err(ServiceGuestPairError::RequestMismatch)
    );
    assert!(matches!(
        provision(activation, domains, full, two, &empty_space),
        Err(ServiceGuestPairError::Cpu(CpuResourceError::Capability(_)))
    ));
    assert_eq!(
        provision(activation, domains, full, one, &cpu_space),
        Err(ServiceGuestPairError::Cpu(
            CpuResourceError::ParallelismExhausted
        ))
    );
    assert_eq!(
        provision(activation, domains, short, two, &cpu_space),
        Err(ServiceGuestPairError::Memory(
            MemoryResourceError::PoolExhausted
        ))
    );
    provision(activation, domains, full, two, &cpu_space).unwrap();
    provision(activation, domains, full, two, &cpu_space).unwrap();
}

fn check_configured_startup(
    owner: &mut RecoveredDeploymentTotalControlPlane<1, 5, 2, 1, 2>,
    files: &InstalledServiceImages<'_>,
    roles: [(TotalServicePreparationBinding, &str); 2],
    scratch: &mut [u8],
    pages: u64,
    configured: bool,
) {
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable, CpuResourceError};
    let setting = InstalledPairBudgetSetting(SettingId::new(5).unwrap());
    let mut reader = CapabilitySpace::<2>::new();
    let read = reader
        .insert(InstalledPairBudgetSetting::OBJECT, Rights::READ)
        .unwrap();
    let wrong = reader.insert(roles[0].0.domain(), Rights::READ).unwrap();
    let mut memory_caps = CapabilitySpace::<6>::new();
    let mut cpu_caps = CapabilitySpace::<2>::new();
    let rights = Rights::CONTROL
        .union(Rights::ALLOCATE)
        .union(Rights::INSPECT);
    let mut memory = MemoryPoolTable::<1, 4, 1>::new(92).unwrap();
    let pool = memory
        .create_root(2 * pages, 1, 0, rights, &mut memory_caps)
        .unwrap();
    let mut cpu = CpuBudgetTable::<2, 2>::new(93).unwrap();
    let [one, two] = [1, 2].map(|n| {
        cpu.create_root(
            CpuBudgetSpec::new(n, 1000, 1000, 1, 1).unwrap(),
            &mut cpu_caps,
        )
        .unwrap()
    });
    let mut attempt = |access,
                       budget: (mrml_kernel::CpuBudgetId, Capability),
                       roles: [(TotalServicePreparationBinding, &str); 2]| {
        let mut called = false;
        let mut custody = ServicePairCapacity {
            memory: ServicePairPool {
                ledger: &mut memory,
                pool: pool.0,
                allocate: pool.1,
                capabilities: &mut memory_caps,
            },
            cpu: ServiceGuestCpuBudget {
                table: &mut cpu,
                budget: budget.0,
                capability: budget.1,
            },
            cpu_issuer: &cpu_caps,
        };
        let result = owner.with_configured_service_pair(
            setting,
            &reader,
            access,
            &mut custody,
            files,
            roles,
            scratch,
            |pair| {
                called = true;
                let members = pair.into_members();
                assert_eq!(
                    members.each_ref().map(|m| m.image().spec().domain()),
                    roles.map(|(role, _)| role.domain())
                );
                assert_ne!(members[0].vcpu(), members[1].vcpu());
            },
        );
        assert_eq!(called, result.is_ok());
        assert_eq!(
            memory
                .usage(pool.0, pool.1, &memory_caps)
                .unwrap()
                .object_pages(),
            0
        );
        assert_eq!(
            cpu.usage(budget.0, budget.1, &cpu_caps)
                .unwrap()
                .reserved_parallelism(),
            0
        );
        assert_eq!(owner.admission().running().count(), 0);
        result
    };
    if !configured {
        assert!(matches!(
            attempt(read, two, roles),
            Err(ServiceGuestPairError::BudgetPolicy(_))
        ));
        return;
    }
    assert!(matches!(
        attempt(wrong, two, roles),
        Err(ServiceGuestPairError::BudgetPolicy(_))
    ));
    assert_eq!(
        attempt(read, two, [roles[1], roles[0]]),
        Err(ServiceGuestPairError::RequestMismatch)
    );
    assert_eq!(
        attempt(read, one, roles),
        Err(ServiceGuestPairError::Cpu(
            CpuResourceError::ParallelismExhausted
        ))
    );
    attempt(read, two, roles).unwrap();
}

#[test]
fn installed_service_pair_charges_both_images_and_unwinds_a_late_refusal() {
    let fixture = hosted_recovery_probe::tests::signed_recovery_image_fixture;
    let (signed_a, ar) = fixture(0x71, ArtifactKind::ServiceImage);
    let (signed_b, br) = fixture(0x72, ArtifactKind::ServiceImage);
    let a = SignedArtifact::decode(&signed_a)
        .unwrap()
        .verify_executable(&ar, ArtifactKind::ServiceImage)
        .unwrap();
    let b = SignedArtifact::decode(&signed_b)
        .unwrap()
        .verify_executable(&br, ArtifactKind::ServiceImage)
        .unwrap();
    let vm = IsolationPlacement::Microvm;
    let bounds = IsolationServiceBounds::new(vm, vm, vm, false, true).unwrap();
    let domains = [
        hosted_recovery_probe::HOSTED_TOTAL_COMPONENT_DOMAIN,
        hosted_recovery_probe::HOSTED_TOTAL_SECONDARY_DOMAIN,
    ];
    let members = || {
        [(0, APP, &a), (1, SERVICE, &b)].map(|(i, package, image)| {
            let identity = IsolationServiceIdentity::new(
                domains[i],
                ObjectId(21 + i as u64),
                1,
                image.artifact().version(),
                TotalMicrovmClass::MicrovmEligible,
            )
            .unwrap();
            ServicePairMember {
                binding: TotalServicePreparationBinding::new(bounds, identity),
                package,
                image,
            }
        })
    };
    let sizes = [&a, &b].map(|image| image.image().image_size() as usize);
    let pages: u64 = sizes
        .map(|n| (n as u64).div_ceil(PAGE_SIZE))
        .into_iter()
        .sum();
    let mut scratch = vec![0xb7; sizes[0] + sizes[1] + 1];
    let mut ledger = MemoryPoolTable::<2, 2, 1>::new(72).unwrap();
    let mut caps = CapabilitySpace::<6>::new();
    let rights = Rights::ALLOCATE
        .union(Rights::INSPECT)
        .union(Rights::CONTROL);
    let small = ledger
        .create_root(pages - 1, 1, 0, rights, &mut caps)
        .unwrap();
    let full = ledger.create_root(pages, 1, 0, rights, &mut caps).unwrap();
    for maximum in [
        RuntimeIsolationPlacement::NativeService,
        RuntimeIsolationPlacement::Microvm,
    ] {
        let records = graphics_fixture_records(33, &a, &b, maximum);
        let (release, key) = signed_fixture_release(&records);
        let (boot, length) = hosted_total_handoff(8, Some([0x51; 16]), 14);
        let handoff = BootHandoff::decode(&boot[..length], |_| {}).unwrap();
        for (duplicate, configured) in [(false, false), (true, false), (false, true)] {
            let (first, root) = if duplicate {
                (&signed_a, &ar)
            } else {
                (&signed_b, &br)
            };
            let mut first_output = vec![0; first.len()];
            let mut second_output = vec![0; signed_a.len()];
            let reads = [
                hosted_recovery_probe::HostedInstalledService {
                    signed_bytes: first,
                    root,
                    output: &mut first_output,
                },
                hosted_recovery_probe::HostedInstalledService {
                    signed_bytes: &signed_a,
                    root: &ar,
                    output: &mut second_output,
                },
            ];
            let budget = configured.then(|| {
                members().map(|member| ServiceDomainResources {
                    domain: member.binding.domain(),
                    vcpus: 1,
                    total_pages: 2 * u64::from(member.image.image().image_size())
                        .div_ceil(PAGE_SIZE),
                })
            });
            let recovered = hosted_recovery_probe::tests::recover_pair_images::<5>(
                &handoff, &release, &key, reads, budget,
            );
            if duplicate || maximum == RuntimeIsolationPlacement::NativeService {
                assert!(matches!(
                    recovered,
                    Err(hosted_recovery_probe::HostedRecoveryProbeBuildError::Probe(
                        hosted_recovery_probe::HostedRecoveryProbeError::ServiceExecutable
                    ))
                ));
                continue;
            }
            let (mut installed, files) = recovered.unwrap();
            let roles = members().map(|m| (m.binding, m.package));
            let selected = files.select_members(&installed, roles).unwrap();
            assert_eq!(selected[0].image.artifact().digest(), a.artifact().digest());
            assert_eq!(selected[1].image.artifact().digest(), b.artifact().digest());
            assert!(
                files
                    .select_members(
                        &installed,
                        [(roles[0].0, roles[1].1), (roles[1].0, roles[0].1)]
                    )
                    .is_err()
            );
            let mut staging = vec![0xb7; scratch.len()];
            check_configured_startup(
                &mut installed,
                &files,
                roles,
                &mut staging,
                pages,
                configured,
            );
            check_stopped_pair_resources(&mut installed, selected, &mut staging, pages);
            check_installed_owner_provisioning(&mut installed, &files, roles, &mut staging);
        }
        let mut owner = recover_two_role_fixture(&release, &key);
        let mut reserve = |budget: (MemoryPoolId, Capability),
                           inputs: [ServicePairMember<'_, '_>; 2],
                           expected| {
            let mut pool = ServicePairPool {
                ledger: &mut ledger,
                capabilities: &mut caps,
                pool: budget.0,
                allocate: budget.1,
            };
            let result =
                owner.with_reserved_service_pair(inputs, &mut pool, &mut scratch, |images| {
                    assert_ne!(images[0].object(), images[1].object());
                    for (i, (loaded, verified)) in images.iter().zip([&a, &b]).enumerate() {
                        assert_eq!(loaded.spec().domain(), domains[i]);
                        let mut bytes = vec![0; sizes[i]];
                        assert_eq!(
                            loaded.entry(),
                            verified.image().materialize(&mut bytes).unwrap()
                        );
                        assert_eq!(loaded.image(), bytes);
                    }
                    images.map(|m| m.object())
                });
            assert_eq!(result.as_ref().err(), expected);
            if let Ok(objects) = &result {
                for &object in objects {
                    assert!(ledger.object_backing(object).is_err());
                }
            }
            if result.is_err() {
                assert!(scratch.iter().all(|byte| *byte == 0xb7));
            }
            let inspect = if budget.0 == full.0 { full.1 } else { small.1 };
            let usage = ledger.usage(budget.0, inspect, &caps).unwrap();
            assert_eq!(usage.object_pages(), 0);
            assert_eq!(usage.live_objects(), 0);
            assert_eq!(owner.admission().running().count(), 0);
            result
        };
        if maximum == RuntimeIsolationPlacement::NativeService {
            reserve(full, members(), Some(&ServicePairError::ReleaseMismatch)).unwrap_err();
            assert!(scratch.iter().all(|b| *b == 0xb7));
            continue;
        }
        let mut wrong: [ServicePairMember<'_, '_>; 2] = members();
        wrong[1].image = &a;
        reserve(full, wrong, Some(&ServicePairError::ReleaseMismatch)).unwrap_err();
        reserve(
            small,
            members(),
            Some(&ServicePairError::Memory(
                MemoryResourceError::PoolExhausted,
            )),
        )
        .unwrap_err();
        reserve(
            (full.0, small.1),
            members(),
            Some(&ServicePairError::Memory(MemoryResourceError::Capability(
                CapabilityError::PermissionDenied,
            ))),
        )
        .unwrap_err();
        let old = reserve(full, members(), None).unwrap();
        let new = reserve(full, members(), None).unwrap();
        assert!(old.into_iter().zip(new).all(|(a, b)| a != b));
        assert!(scratch[..sizes[0] + sizes[1]].iter().all(|b| *b == 0));
        assert_eq!(scratch.last(), Some(&0xb7));
    }
}

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
include!("stopped_fixture_tests.rs");

type NetworkFixtureConfig = RecoveredDeploymentTotalControlPlane<1, 5, 2, 1, 2>;
type NetworkFixtureCapacity<'a> = ServicePairCapacity<'a, 1, 4, 1, 10, 1, 2, 1>;

fn with_network_charge_fixture(
    inspect: impl FnOnce(
        &mut NetworkFixtureConfig,
        &InstalledServiceImages<'_>,
        [ServicePairMember<'_, '_>; 2],
        &mut NetworkFixtureCapacity<'_>,
        &mut [u8],
    ),
) {
    let (bytes, pin) = hosted_recovery_probe::tests::signed_recovery_image_fixture(
        0xb2,
        ArtifactKind::ServiceImage,
    );
    with_network_charge_fixture_image(&bytes, &pin, inspect);
}

fn with_network_charge_fixture_image(
    network_bytes: &[u8],
    network_pin: &TrustRoot,
    inspect: impl FnOnce(
        &mut NetworkFixtureConfig,
        &InstalledServiceImages<'_>,
        [ServicePairMember<'_, '_>; 2],
        &mut NetworkFixtureCapacity<'_>,
        &mut [u8],
    ),
) {
    let kind = ArtifactKind::ServiceImage;
    let (peer_bytes, peer_pin) =
        hosted_recovery_probe::tests::signed_recovery_image_fixture(0xb1, kind);
    with_network_charge_fixture_members(
        [(&peer_bytes, &peer_pin), (network_bytes, network_pin)],
        |images| signed_fixture_release(&fixture_pair_records(
            33, images, RuntimeIsolationPlacement::Microvm,
        )),
        inspect,
    );
}

fn with_network_charge_fixture_members(
    envelopes: [(&[u8], &TrustRoot); 2],
    seal: impl FnOnce([(&str, &VerifiedExecutable<'_>); 2]) -> (std::vec::Vec<u8>, [u8; 64]),
    inspect: impl FnOnce(
        &mut NetworkFixtureConfig,
        &InstalledServiceImages<'_>,
        [ServicePairMember<'_, '_>; 2],
        &mut NetworkFixtureCapacity<'_>,
        &mut [u8],
    ),
) {
    use mrml_kernel::{CpuBudgetSpec, CpuBudgetTable};

    let kind = ArtifactKind::ServiceImage;
    let [peer, network] = envelopes.map(|(envelope, pin)| {
        SignedArtifact::decode(envelope)
            .unwrap()
            .verify_executable(pin, kind)
            .unwrap()
    });
    let images = [
        ("org.mrml.fixture.app", &peer),
        ("org.mrml.fixture.network", &network),
    ];
    let (release, key) = seal(images);
    let domains = [
        hosted_recovery_probe::HOSTED_TOTAL_COMPONENT_DOMAIN,
        hosted_recovery_probe::HOSTED_TOTAL_SECONDARY_DOMAIN,
    ];
    let vm = IsolationPlacement::Microvm;
    let bounds = IsolationServiceBounds::new(vm, vm, vm, false, true).unwrap();
    let members = [0, 1].map(|index| ServicePairMember {
        binding: TotalServicePreparationBinding::new(
            bounds,
            IsolationServiceIdentity::new(
                domains[index],
                ObjectId(21 + index as u64),
                1,
                1,
                TotalMicrovmClass::MicrovmEligible,
            )
            .unwrap(),
        ),
        package: images[index].0,
        image: images[index].1,
    });
    let budgets = members.map(|member| ServiceDomainResources {
        domain: member.binding.domain(),
        vcpus: 1,
        total_pages: 2 * member.stopped_image_pages_per_copy(),
    });
    let (boot, length) = hosted_total_handoff(8, Some([0x51; 16]), 14);
    let handoff = BootHandoff::decode(&boot[..length], |_| {}).unwrap();
    let mut peer_output = vec![0; envelopes[0].0.len()];
    let mut network_output = vec![0; envelopes[1].0.len()];
    let reads = [
        hosted_recovery_probe::HostedInstalledService {
            signed_bytes: envelopes[0].0,
            root: envelopes[0].1,
            output: &mut peer_output,
        },
        hosted_recovery_probe::HostedInstalledService {
            signed_bytes: envelopes[1].0,
            root: envelopes[1].1,
            output: &mut network_output,
        },
    ];
    let (mut owner, files) = hosted_recovery_probe::tests::recover_pair_images::<5>(
        &handoff,
        &release,
        &key,
        reads,
        Some(budgets),
    )
    .unwrap();
    let mut scratch = vec![
        0;
        members
            .iter()
            .map(|m| m.image.image().image_size() as usize)
            .sum()
    ];
    let mut memory = MemoryPoolTable::<1, 4, 1>::new(83).unwrap();
    let mut caps = CapabilitySpace::<10>::new();
    let rights = Rights::ALLOCATE
        .union(Rights::CONTROL)
        .union(Rights::INSPECT);
    let (pool, allocate) = memory
        .create_root(
            budgets.iter().map(|b| b.total_pages).sum(),
            1,
            0,
            rights,
            &mut caps,
        )
        .unwrap();
    let mut cpu = CpuBudgetTable::<1, 2>::new(84).unwrap();
    let mut cpu_issuer = CapabilitySpace::<1>::new();
    let (budget, capability) = cpu
        .create_root(
            CpuBudgetSpec::new(2, 1000, 1000, 1, 1).unwrap(),
            &mut cpu_issuer,
        )
        .unwrap();
    inspect(
        &mut owner,
        &files,
        members,
        &mut ServicePairCapacity {
            memory: ServicePairPool {
                ledger: &mut memory,
                pool,
                allocate,
                capabilities: &mut caps,
            },
            cpu: ServiceGuestCpuBudget {
                table: &mut cpu,
                budget,
                capability,
            },
            cpu_issuer: &cpu_issuer,
        },
        &mut scratch,
    );
    assert_eq!(
        memory.usage(pool, allocate, &caps).unwrap().object_pages(),
        0
    );
    assert_eq!(
        cpu.usage(budget, capability, &cpu_issuer)
            .unwrap()
            .reserved_parallelism(),
        0
    );
    assert!(scratch.iter().all(|byte| *byte == 0));
    assert_eq!(owner.admission().running().count(), 0);
}

#[test]
fn fixture_network_handoff_retains_only_its_original_charge() {
    use mrml_package_format::{ActivatedSystemGeneration, ActivatedSystemRelease};

    let with_pair = |inspect: &mut dyn FnMut(
        ActivatedSystemRelease,
        ServiceGuestPair<'_>,
        [ServicePairMember<'_, '_>; 2],
    )| {
        with_network_charge_fixture(|owner, files, members, capacity, scratch| {
            let mut reader = CapabilitySpace::<1>::new();
            let read = reader
                .insert(InstalledPairBudgetSetting::OBJECT, Rights::READ)
                .unwrap();
            let active = owner.installed_admission().release().active_release();
            owner
                .with_configured_service_pair(
                    InstalledPairBudgetSetting(SettingId::new(5).unwrap()),
                    &reader,
                    read,
                    capacity,
                    files,
                    members.map(|m| (m.binding, m.package)),
                    scratch,
                    |pair| inspect(active, pair, members),
                )
                .unwrap();
        });
    };

    with_pair(&mut |active, pair, members| {
        let owner = pair.fixture_charge_owner();
        let [peer, network_charge] = pair.reservation_ids();
        let digest = members[1].image.artifact().digest();
        let domains = members.map(|member| member.binding.domain());
        let generation = active.generation();
        let stale = ActivatedSystemRelease::new(
            ActivatedSystemGeneration::new(
                generation.generation(),
                *generation.generation_digest(),
                *generation.interface_catalog_digest(),
                generation.activation_sequence() + 1,
                generation.source_object(),
                generation.source_generation(),
            )
            .unwrap(),
            active.release(),
        );
        assert!(
            pair.retain_fixture_network_charge(owner, &stale, domains[1], digest, network_charge.1)
                .is_none()
        );
        assert!(
            pair.retain_fixture_network_charge(
                owner,
                &active,
                domains[1],
                &[0; 64],
                network_charge.1
            )
            .is_none()
        );
        assert!(
            pair.retain_fixture_network_charge(
                owner,
                &active,
                domains[0],
                digest,
                network_charge.1
            )
            .is_none()
        );
        assert!(
            pair.retain_fixture_network_charge(owner, &active, domains[1], digest, peer.1)
                .is_none()
        );

        // The second Config/RAM owner issues the same numeric IDs under the
        // same release. It still cannot stand in for the first live owner.
        with_pair(&mut |other_active, other_pair, _| {
            assert!(other_active == active);
            assert_eq!(other_pair.reservation_ids(), pair.reservation_ids());
            let other_owner = other_pair.fixture_charge_owner();
            assert!(other_owner.retains(network_charge.1));
            assert!(
                pair.retain_fixture_network_charge(
                    other_owner,
                    &active,
                    domains[1],
                    digest,
                    network_charge.1
                )
                .is_none()
            );
            assert!(other_owner.retains(network_charge.1));
            assert!(owner.retains(network_charge.1));
        });
        let held = pair
            .retain_fixture_network_charge(owner, &active, domains[1], digest, network_charge.1)
            .unwrap();
        assert_eq!(held.ram(), network_charge.1);
        assert_eq!(held.image().object(), network_charge.0);
        assert_eq!(held.image().digest(), digest);
        assert_eq!(held.image().spec().domain(), domains[1]);
        assert!(owner.retains(network_charge.1));
        assert!(owner.retains(peer.1));
    });
}

mod network_owning_fixture {
    use super::*;
    use crate::service_guest_pair::{WorkloadRegistrationId, WorkloadWithdrawal};
    use crate::service_pair::PreparedImages;
    use mrml_package_format::ActivatedSystemRelease;

    type FixtureStaging<'a, 'p> = PreparedImages<'a, 'p, 1, 4, 1, 10>;

    /// Owns the actual stopped pair because the staging guard also owns the
    /// original two-domain admission. Only the selected Network member is lent.
    struct NetworkFixtureReservation<'a, 'p> {
        activation: ActivatedSystemRelease,
        network: usize,
        images: Option<[StoppedServiceImage<'a>; 2]>,
        withdrawal: Option<WorkloadWithdrawal>,
        staging: FixtureStaging<'a, 'p>,
        cpu: &'a mut ServiceGuestCpuBudget<'p, 1, 2>,
        issuer: &'p CapabilitySpace<1>,
    }

    /// A read of the original fixture issuer's ledgers. Neither value says
    /// whether a private backing mapping or any native translation retired.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ChargeOnlyObservation {
        Outstanding,
        AbsentFromIssuerLedgers,
        Incomplete,
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum RecordVisibility {
        Exact,
        Absent,
        Other,
    }

    fn observe_original_charge(
        issued: [WorkloadRegistrationId; 2],
        pool: &mut ServicePairPool<'_, 1, 4, 1, 10>,
        cpu: &mut ServiceGuestCpuBudget<'_, 1, 2>,
        issuer: &CapabilitySpace<1>,
    ) -> ChargeOnlyObservation {
        let visible = issued.map(|(stage, ram, vcpu)| {
            let object = |id| match pool.ledger.object_pool(id) {
                Ok(found) if found == pool.pool => RecordVisibility::Exact,
                Err(MemoryResourceError::InvalidObject) => RecordVisibility::Absent,
                _ => RecordVisibility::Other,
            };
            let cpu_slot = match cpu
                .table
                .inspect_vcpu_reservation(vcpu, cpu.capability, issuer)
            {
                Ok(_) => RecordVisibility::Exact,
                Err(mrml_kernel::CpuResourceError::InvalidReservation) => {
                    RecordVisibility::Absent
                }
                _ => RecordVisibility::Other,
            };
            [object(stage), object(ram), cpu_slot]
        });
        if visible
            .iter()
            .flatten()
            .all(|record| *record == RecordVisibility::Exact)
        {
            return ChargeOnlyObservation::Outstanding;
        }
        if !visible
            .iter()
            .flatten()
            .all(|record| *record == RecordVisibility::Absent)
        {
            return ChargeOnlyObservation::Incomplete;
        }
        match pool.ledger.usage(pool.pool, pool.allocate, pool.capabilities) {
            Ok(usage) if usage.object_pages() == 0 && usage.live_objects() == 0 => {
                ChargeOnlyObservation::AbsentFromIssuerLedgers
            }
            _ => ChargeOnlyObservation::Incomplete,
        }
    }

    impl NetworkFixtureReservation<'_, '_> {
        fn image(&self) -> &StoppedServiceImage<'_> {
            &self.images.as_ref().unwrap()[self.network]
        }

        fn registrations(&self) -> [WorkloadRegistrationId; 2] {
            self.withdrawal.as_ref().unwrap().registrations(
                self.images
                    .as_ref()
                    .unwrap()
                    .each_ref()
                    .map(|image| image.image().object()),
            )
        }

        fn charges_are_live(&mut self) -> bool {
            let registrations = self.registrations();
            let pool = self.staging.pool();
            observe_original_charge(registrations, pool, &mut *self.cpu, self.issuer)
                == ChargeOnlyObservation::Outstanding
        }

    }

    impl Drop for NetworkFixtureReservation<'_, '_> {
        fn drop(&mut self) {
            drop(self.images.take());
            if let Some(withdrawal) = self.withdrawal.take() {
                withdrawal.withdraw(self.staging.pool(), self.cpu, self.issuer);
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ConstructorOutcome {
        Refused,
        Stopped,
    }

    struct InertNetworkConstruction<'a, 'p> {
        outcome: ConstructorOutcome,
        original: NetworkFixtureReservation<'a, 'p>,
    }

    impl<'a, 'p> InertNetworkConstruction<'a, 'p> {
        /// Return the original owner on refusal or cancellation. This consumes
        /// the constructor result and does not execute withdrawal.
        fn return_to_owner(self) -> NetworkFixtureReservation<'a, 'p> {
            self.original
        }
    }

    /// Test-only form of the Config handoff with an owner-bearing result. The
    /// callback takes the reservation by move, under the original ledger borrows.
    fn with_owned_network_fixture<'a, 'p, T>(
        owner: &'a mut NetworkFixtureConfig,
        capacity: &'a mut NetworkFixtureCapacity<'p>,
        files: &InstalledServiceImages<'_>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        scratch: &'a mut [u8],
        construct: impl FnOnce(NetworkFixtureReservation<'a, 'p>) -> T,
    ) -> Result<T, ServiceGuestPairError> {
        // The artificial fixture already owns this Config READ. Keep the real
        // committed setting, selected image and capacity checks on the entry.
        let mut reader = CapabilitySpace::<1>::new();
        let read = reader
            .insert(InstalledPairBudgetSetting::OBJECT, Rights::READ)
            .unwrap();
        let activation = owner.installed_admission().release().active_release();
        let domains = InstalledPairBudgetSetting(SettingId::new(5).unwrap())
            .read(
                owner.configuration().recovered().configuration(),
                &reader,
                read,
                activation,
            )
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let request = ServicePairProvisionRequest {
            activation,
            policy: owner.policy(),
            domains,
        };
        let members = request.check_images(owner, files, roles)?;
        let network = members
            .iter()
            .position(|member| member.package == "org.mrml.fixture.network")
            .ok_or(ServiceGuestPairError::RequestMismatch)?;

        let cpu = &mut capacity.cpu;
        let issuer = capacity.cpu_issuer;
        issuer
            .authorize(cpu.capability, Rights::ALLOCATE.union(Rights::CONTROL))
            .map_err(|error| {
                ServiceGuestPairError::Cpu(mrml_kernel::CpuResourceError::Capability(error))
            })?;
        let (mut staging, images) = owner
            .prepare_pair_images(members, &mut capacity.memory, scratch)
            .map_err(ServiceGuestPairError::Admission)?
            .into_retained();
        let (withdrawal, images) =
            WorkloadWithdrawal::reserve(images, staging.pool(), cpu, issuer)?;
        Ok(construct(NetworkFixtureReservation {
            activation,
            network,
            images: Some(images),
            withdrawal: Some(withdrawal),
            staging,
            cpu,
            issuer,
        }))
    }

    #[cfg(all(target_os = "linux", feature = "hosted-network-refusal-fixture"))]
    include!("network_host_copy_fixture.rs");

    #[test]
    fn owning_fixture_network_charge_survives_constructor_callback() {
        with_network_charge_fixture(|owner, files, members, capacity, scratch| {
            let activation = owner.installed_admission().release().active_release();
            let network = members[1];
            let mut previous = None;
            for outcome in [ConstructorOutcome::Refused, ConstructorOutcome::Stopped] {
                let mut handoff = None;
                let mut result = with_owned_network_fixture(
                    owner,
                    capacity,
                    files,
                    members.map(|member| (member.binding, member.package)),
                    scratch,
                    |mut original| {
                        assert!(original.charges_are_live());
                        assert_eq!(original.activation, activation);
                        assert_eq!(
                            original.image().image().digest(),
                            network.image.artifact().digest()
                        );
                        assert_eq!(
                            original.image().image().spec().domain(),
                            network.binding.domain()
                        );
                        handoff = Some(original.registrations());
                        InertNetworkConstruction { outcome, original }
                    },
                )
                .unwrap();

                // After callback return both ledger charges are still live under
                // their original owner, on success and on a refused construction.
                assert_eq!(result.outcome, outcome);
                assert!(result.original.charges_are_live());
                let mut returned = result.return_to_owner();
                let issued = handoff.unwrap();
                assert_eq!(returned.registrations(), issued);
                assert_eq!(returned.activation, activation);
                assert_eq!(
                    returned.image().image().digest(),
                    network.image.artifact().digest()
                );
                assert!(returned.charges_are_live());
                let unrelated_issuer = CapabilitySpace::<1>::new();
                assert_eq!(
                    observe_original_charge(
                        issued,
                        returned.staging.pool(),
                        &mut *returned.cpu,
                        &unrelated_issuer,
                    ),
                    ChargeOnlyObservation::Incomplete,
                );

                // Only the returned Config owner can release. Moving it here
                // consumes the unique withdrawal, and a later reservation must
                // leave every old identity invalid.
                drop(returned);
                assert_eq!(
                    observe_original_charge(
                        issued,
                        &mut capacity.memory,
                        &mut capacity.cpu,
                        capacity.cpu_issuer,
                    ),
                    ChargeOnlyObservation::AbsentFromIssuerLedgers,
                );
                for (stage, ram, vcpu) in issued {
                    assert!(capacity.memory.ledger.object_pool(stage).is_err());
                    assert!(capacity.memory.ledger.object_pool(ram).is_err());
                    assert!(
                        capacity
                            .cpu
                            .table
                            .inspect_vcpu_reservation(
                                vcpu,
                                capacity.cpu.capability,
                                capacity.cpu_issuer
                            )
                            .is_err()
                    );
                }
                assert_eq!(
                    capacity
                        .memory
                        .ledger
                        .usage(
                            capacity.memory.pool,
                            capacity.memory.allocate,
                            capacity.memory.capabilities
                        )
                        .unwrap()
                        .object_pages(),
                    0
                );
                if let Some(old) = previous.replace(issued) {
                    assert!(
                        issued
                            .iter()
                            .zip(old)
                            .all(|(&(a, b, c), (x, y, z))| a != x && b != y && c != z)
                    );
                }
            }
        });
    }

    #[test]
    fn prior_activation_withdrawal_does_not_release_the_new_issuer() {
        let kind = ArtifactKind::ServiceImage;
        let (peer_bytes, peer_root) =
            hosted_recovery_probe::tests::signed_recovery_image_fixture(0xb1, kind);
        let (network_bytes, network_root) =
            hosted_recovery_probe::tests::signed_recovery_image_fixture(0xb2, kind);
        let envelopes = [
            (&peer_bytes[..], &peer_root),
            (&network_bytes[..], &network_root),
        ];
        with_network_charge_fixture_members(
            envelopes,
            |images| signed_fixture_release(&fixture_pair_records(
                33, images, RuntimeIsolationPlacement::Microvm,
            )),
            |prior_owner, prior_files, prior_members, prior_capacity, prior_scratch| {
                let mut prior = with_owned_network_fixture(
                    prior_owner,
                    prior_capacity,
                    prior_files,
                    prior_members.map(|member| (member.binding, member.package)),
                    prior_scratch,
                    |original| original,
                )
                .unwrap();
                let prior_activation = prior.activation;
                let prior_ids = prior.registrations();
                assert!(prior.charges_are_live());

                with_network_charge_fixture_members(
                    envelopes,
                    |images| signed_fixture_release(&fixture_pair_records(
                        34, images, RuntimeIsolationPlacement::Microvm,
                    )),
                    |current_owner, current_files, current_members, current_capacity, current_scratch| {
                        let current_activation = current_owner
                            .installed_admission()
                            .release()
                            .active_release();
                        assert_ne!(prior_activation, current_activation);
                        let roles = current_members.map(|member| (member.binding, member.package));
                        let stale = ServicePairProvisionRequest {
                            activation: prior_activation,
                            policy: current_owner.policy(),
                            domains: current_members.map(|member| ServiceDomainResources {
                                domain: member.binding.domain(),
                                vcpus: 1,
                                total_pages: 2 * member.stopped_image_pages_per_copy(),
                            }),
                        };
                        assert!(matches!(
                            stale.check_images(current_owner, current_files, roles),
                            Err(ServiceGuestPairError::RequestMismatch)
                        ));
                        assert_eq!(
                            current_capacity.memory.ledger.usage(
                                current_capacity.memory.pool,
                                current_capacity.memory.allocate,
                                current_capacity.memory.capabilities,
                            ).unwrap().object_pages(),
                            0,
                        );

                        let mut current = with_owned_network_fixture(
                            current_owner,
                            current_capacity,
                            current_files,
                            roles,
                            current_scratch,
                            |original| original,
                        )
                        .unwrap();
                        let current_ids = current.registrations();
                        // Both independent ledgers start with equal numeric IDs;
                        // neither release identity nor ID equality transfers custody.
                        assert_eq!(prior_ids, current_ids);
                        assert!(current.charges_are_live());
                        drop(prior);
                        assert!(current.charges_are_live());
                        assert_eq!(
                            observe_original_charge(
                                current_ids,
                                current.staging.pool(),
                                &mut *current.cpu,
                                current.issuer,
                            ),
                            ChargeOnlyObservation::Outstanding,
                        );
                        drop(current);
                        assert_eq!(
                            observe_original_charge(
                                current_ids,
                                &mut current_capacity.memory,
                                &mut current_capacity.cpu,
                                current_capacity.cpu_issuer,
                            ),
                            ChargeOnlyObservation::AbsentFromIssuerLedgers,
                        );
                    },
                );
                // The newer charge was observed live after the older owner's
                // withdrawal. Once both callbacks end, check the original
                // issuer ledger after the staging guard has also retired.
                assert_eq!(
                    observe_original_charge(
                        prior_ids,
                        &mut prior_capacity.memory,
                        &mut prior_capacity.cpu,
                        prior_capacity.cpu_issuer,
                    ),
                    ChargeOnlyObservation::AbsentFromIssuerLedgers,
                );
                for (stage, ram, vcpu) in prior_ids {
                    assert!(prior_capacity.memory.ledger.object_pool(stage).is_err());
                    assert!(prior_capacity.memory.ledger.object_pool(ram).is_err());
                    assert!(prior_capacity.cpu.table.inspect_vcpu_reservation(
                        vcpu,
                        prior_capacity.cpu.capability,
                        prior_capacity.cpu_issuer,
                    ).is_err());
                }
            },
        );
    }

    use mrml_kernel::{
        Endpoint, FixedPeerBinding, FixedPeerDelivery, FixedPeerDirection, FixedPeerError,
        FixedPeerReceipt, LauncherReceiptRoute, PhysAddr, Priority, ReceivedMessage,
        RestartPolicy, ServiceError, ServiceRegistrationPlan, ServiceSupervisor, TaskId,
        TaskRuntime, TaskRuntimeError,
        arch::x86_64::UserContext,
    };

    const FIXTURE_CONTROL: ObjectId = ObjectId(0x7a1);
    const FIXTURE_REPLY: ObjectId = ObjectId(0x7a2);
    const COMPLETION: &[u8] = b"offline fixture completion";

    struct FixtureEndpointOwner<'a, 'p> {
        runtime: TaskRuntime<2, 3>,
        binding: Option<FixedPeerBinding>,
        retained: Option<(FixedPeerDelivery, ReceivedMessage)>,
        launcher: TaskId,
        network: TaskId,
        supervisor: ServiceSupervisor<1>,
        pending_service: ServiceRegistrationPlan,
        original: NetworkFixtureReservation<'a, 'p>,
    }

    impl<'a, 'p> FixtureEndpointOwner<'a, 'p> {
        fn construct(original: NetworkFixtureReservation<'a, 'p>) -> Self {
            let context = |root, entry| {
                UserContext::new(PhysAddr::new(root).unwrap(), entry, 0x70_0000).unwrap()
            };
            let mut runtime = TaskRuntime::new(1000, 1).unwrap();
            let launcher = runtime
                .create(Priority::NORMAL, context(0x20_0000, 0x40_0000))
                .unwrap();
            let network = runtime
                .create_for_construction(
                    Priority::NORMAL,
                    context(0x30_0000, original.image().image().entry()),
                )
                .unwrap();
            runtime.validate_unique_page_table_root(network).unwrap();
            let [forward, reverse] =
                [(launcher, FIXTURE_CONTROL), (network, FIXTURE_REPLY)].map(|(sender, object)| {
                    let control = runtime
                        .capabilities_mut(launcher)
                        .unwrap()
                        .insert(object, Rights::CONTROL)
                        .unwrap();
                    let signal = runtime
                        .capabilities_mut(sender)
                        .unwrap()
                        .insert(object, Rights::SIGNAL)
                        .unwrap();
                    FixedPeerDirection::new(sender, Endpoint::new(object), signal, control)
                });
            let binding = runtime
                .install_fixed_peer(launcher, forward, reverse)
                .unwrap();
            // The original stopped task may be planned under this supervisor,
            // but it cannot receive a ServiceId or become runnable yet.
            let supervisor = ServiceSupervisor::<1>::new();
            let pending_service = supervisor
                .plan_registration_in_runtime(
                    original.image().image().spec().domain(),
                    network,
                    RestartPolicy::ONCE_IMMEDIATE,
                    &runtime,
                )
                .unwrap();
            Self {
                runtime,
                binding: Some(binding),
                retained: None,
                launcher,
                network,
                supervisor,
                pending_service,
                original,
            }
        }

        fn confirm(
            &mut self,
            activation: ActivatedSystemRelease,
            network: TaskId,
            endpoints: [ObjectId; 2],
            delivery: FixedPeerDelivery,
        ) -> Result<FixedPeerReceipt, FixedPeerError> {
            if activation != self.original.activation
                || self.runtime.construction_pending(network) != Ok(true)
                || self.runtime.construction_quarantined(network) != Ok(false)
            {
                return Err(FixedPeerError::Unauthorized);
            }
            let [control, reply] = endpoints;
            let mut reader = LauncherReceiptRoute::from_startup(
                &self.runtime,
                self.binding.as_mut().ok_or(FixedPeerError::Unauthorized)?,
                self.launcher,
                network,
                control,
                reply,
                COMPLETION,
            )?;
            let (held, envelope) = self
                .retained
                .as_ref()
                .ok_or(FixedPeerError::StaleDelivery)?;
            if *held != delivery {
                return Err(FixedPeerError::StaleDelivery);
            }
            let receipt = reader.confirm(&self.runtime, delivery, envelope)?;
            self.retained = None;
            Ok(receipt)
        }
    }

    #[test]
    fn stopped_network_endpoint_receipt_keeps_config_charge() {
        use mrml_package_format::ActivatedSystemGeneration;

        // This artificial PE uses a user-range image base so the saved
        // context is constructed from the same verified fixture entry.
        let mut payload = hosted_recovery_probe::tests::recovery_service_image_fixture(0xb3);
        payload[0xb0..0xb8].copy_from_slice(&0x40_0000u64.to_le_bytes());
        let (bytes, pin) = hosted_recovery_probe::tests::signed_recovery_payload_fixture(
            0xb3,
            ArtifactKind::ServiceImage,
            &payload,
        );
        with_network_charge_fixture_image(
            &bytes,
            &pin,
            |owner, files, members, capacity, scratch| {
                let selected = owner.installed_admission().release().active_release();
                let mut fixture = with_owned_network_fixture(
                    owner,
                    capacity,
                    files,
                    members.map(|member| (member.binding, member.package)),
                    scratch,
                    FixtureEndpointOwner::construct,
                )
                .unwrap();
                let original = fixture.original.registrations();
                assert_eq!(fixture.original.activation, selected);
                let network_object = fixture.original.image().image().spec().domain();
                assert_eq!(fixture.pending_service.object(), network_object);
                assert_eq!(fixture.pending_service.task(), fixture.network);
                assert_eq!(
                    fixture
                        .supervisor
                        .plan_registration_in_runtime(
                            network_object,
                            fixture.network,
                            RestartPolicy::ONCE_IMMEDIATE,
                            &fixture.runtime,
                        )
                        .unwrap(),
                    fixture.pending_service,
                );
                let route = fixture
                    .runtime
                    .snapshot_fixed_peer(fixture.binding.as_ref().unwrap())
                    .unwrap();
                assert_eq!(route.owner(), fixture.launcher);
                assert_eq!(
                    route.directions(),
                    [
                        (fixture.launcher, FIXTURE_CONTROL),
                        (fixture.network, FIXTURE_REPLY),
                    ],
                );
                let refused_plan = fixture
                    .supervisor
                    .plan_registration_in_runtime(
                        network_object,
                        fixture.network,
                        RestartPolicy::ONCE_IMMEDIATE,
                        &fixture.runtime,
                    )
                    .unwrap();
                assert_eq!(
                    fixture
                        .supervisor
                        .commit_registration_with_runtime(refused_plan, &fixture.runtime),
                    Err(ServiceError::Runtime(
                        TaskRuntimeError::ConstructionPending,
                    )),
                );
                assert_eq!(fixture.pending_service.task(), fixture.network);
                assert_eq!(fixture.runtime.current(), None);
                assert_eq!(
                    fixture.runtime.construction_pending(fixture.network),
                    Ok(true)
                );
                assert_eq!(
                    fixture
                        .runtime
                        .context(fixture.network)
                        .unwrap()
                        .instruction_pointer(),
                    fixture.original.image().image().entry()
                );

                // Only the artificial Launcher is selected by the in-memory
                // scheduler. The fixture injects both envelopes from the trusted
                // owner entry, with Network remaining construction-blocked.
                fixture.runtime.start();
                assert_eq!(fixture.runtime.current(), Some(fixture.launcher));
                let binding = fixture.binding.as_mut().unwrap();
                let route = binding.route_id();
                let forward = fixture
                    .runtime
                    .deliver_fixed_peer(binding, fixture.launcher, b"offline fixture request", 0)
                    .unwrap();
                let reverse = fixture
                    .runtime
                    .deliver_fixed_peer(binding, fixture.network, COMPLETION, 0)
                    .unwrap();
                fixture
                    .runtime
                    .receive_fixed_peer_retained(
                        binding,
                        reverse,
                        COMPLETION.len(),
                        &mut fixture.retained,
                    )
                    .unwrap();

                let generation = selected.generation();
                let other_activation = ActivatedSystemRelease::new(
                    ActivatedSystemGeneration::new(
                        generation.generation(),
                        *generation.generation_digest(),
                        *generation.interface_catalog_digest(),
                        generation.activation_sequence() + 1,
                        generation.source_object(),
                        generation.source_generation(),
                    )
                    .unwrap(),
                    selected.release(),
                );
                let network = fixture.network;
                let stale = TaskId::from_token(network.token() + (1 << 32));
                let exact = [FIXTURE_CONTROL, FIXTURE_REPLY];
                for (activation, sender, endpoints) in [
                    (other_activation, network, exact),
                    (selected, stale, exact),
                    (selected, network, [FIXTURE_REPLY, FIXTURE_CONTROL]),
                ] {
                    assert_eq!(
                        fixture.confirm(activation, sender, endpoints, reverse),
                        Err(FixedPeerError::Unauthorized)
                    );
                    assert_eq!(fixture.retained.as_ref().unwrap().0, reverse);
                    assert!(fixture.original.charges_are_live());
                }
                assert_eq!(
                    fixture.confirm(selected, network, exact, forward),
                    Err(FixedPeerError::StaleDelivery)
                );
                assert_eq!(
                    fixture
                        .confirm(selected, network, exact, reverse)
                        .unwrap()
                        .delivery(),
                    reverse
                );
                assert!(fixture.retained.is_none());
                assert_eq!(
                    fixture.confirm(selected, network, exact, reverse),
                    Err(FixedPeerError::StaleDelivery)
                );
                assert_eq!(fixture.original.registrations(), original);
                assert!(fixture.original.charges_are_live());
                assert!(matches!(
                    fixture
                        .runtime
                        .withdraw_fixed_peer(&mut fixture.binding, route),
                    Err(FixedPeerError::Pending)
                ));

                // Trusted fixture cleanup can drain the blocked inbox by exact
                // envelope. It does not acknowledge a delivery as a running guest.
                let envelope = fixture
                    .runtime
                    .receive_ipc_envelope_bounded(network, 32, 0)
                    .unwrap();
                assert_eq!(envelope.endpoint(), FIXTURE_CONTROL);
                fixture
                    .runtime
                    .retire_fixed_peer(
                        fixture.binding.as_mut().unwrap(),
                        network,
                        forward,
                        &envelope,
                    )
                    .unwrap();
                fixture
                    .runtime
                    .withdraw_fixed_peer(&mut fixture.binding, route)
                    .unwrap();
                assert!(fixture.binding.is_none());
                // Retiring both directed endpoints is not a constructed-task
                // admission receipt. The original supervisor plan and charge
                // remain held, and the task still cannot be published.
                let after_route = fixture
                    .supervisor
                    .plan_registration_in_runtime(
                        network_object,
                        network,
                        RestartPolicy::ONCE_IMMEDIATE,
                        &fixture.runtime,
                    )
                    .unwrap();
                assert_eq!(after_route, fixture.pending_service);
                assert_eq!(
                    fixture
                        .supervisor
                        .commit_registration_with_runtime(after_route, &fixture.runtime),
                    Err(ServiceError::Runtime(
                        TaskRuntimeError::ConstructionPending,
                    )),
                );
                assert_eq!(fixture.runtime.construction_pending(network), Ok(true));
                assert_eq!(fixture.runtime.current(), Some(fixture.launcher));
                assert!(fixture.original.charges_are_live());
                drop(fixture);

                for (stage, ram, _) in original {
                    assert!(capacity.memory.ledger.object_pool(stage).is_err());
                    assert!(capacity.memory.ledger.object_pool(ram).is_err());
                }
            },
        );
    }
}
