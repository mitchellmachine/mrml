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
