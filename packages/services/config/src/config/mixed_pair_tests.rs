mod mixed_images {
    use super::*;
    use mrml_kernel::IsolationApplicationSpec;

    const APP: &str = "org.mrml.app.graphics-client";
    const SERVICE: &str = "org.mrml.service.graphics";
    const RENDER: &str = "org.mrml.interface.graphics.render";
    const FINGERPRINT: [u8; 32] = [
        0x32, 0xfc, 0x04, 0x3e, 0xd8, 0x92, 0xe5, 0x4e, 0xd3, 0x41, 0xb0, 0x08, 0x1a, 0x9d, 0x8a,
        0x15, 0xbd, 0x88, 0x99, 0x92, 0x72, 0xdf, 0x92, 0xc9, 0xff, 0xe2, 0xbb, 0xcf, 0x91, 0xbf,
        0xf8, 0xe8,
    ];

    fn exercise(
        app: &VerifiedExecutable<'_>,
        provider: &VerifiedExecutable<'_>,
        service_max: RuntimeIsolationPlacement,
    ) {
        let gen_id = 33;
        let roles = [(APP, app.artifact()), (SERVICE, provider.artifact())];
        let records = roles.map(|(package_id, a)| SystemGenerationDigestRecord {
            package_id,
            version: a.version(),
            artifact_digest: a.digest(),
        });
        let mut generation = [0; 384];
        let len = encode_system_generation(gen_id, &records, &mut generation).unwrap();
        let generation = &generation[..len];
        let mut catalog = [0; 384];
        let len = encode_interface_catalog(
            gen_id,
            &[ComponentInterfaceRequirement::exact(APP, RENDER, 1, FINGERPRINT).unwrap()],
            &[ComponentInterfaceProvider::exact(
                SERVICE,
                RENDER,
                1,
                FINGERPRINT,
                ComponentProviderForms::MICROVM,
            )
            .unwrap()],
            &mut catalog,
        )
        .unwrap();
        let catalog = &catalog[..len];
        let vm = RuntimeIsolationPlacement::Microvm;
        let runtime = roles.map(|(package_id, a)| {
            let placement = if package_id == SERVICE {
                service_max
            } else {
                vm
            };
            RuntimeInventoryRecord {
                package_id,
                version: a.version(),
                artifact_digest: a.digest(),
                class: RuntimeIsolationClass::MicrovmEligible,
                must_run: true,
                preferred: placement,
                minimum: placement,
                maximum: placement,
                supported: vm.bit() | placement.bit(),
                reason: "",
            }
        });
        let mut inventory = [0; 512];
        let len = encode_runtime_inventory(gen_id, &runtime, &mut inventory).unwrap();
        // Public, deterministic host-test material, scoped to these exact records.
        let mut key = vec![0; LAMPORT_PRIVATE_KEY_BYTES];
        let mut fixture_key = mrml_crypto::Shake256::new();
        fixture_key.update(generation);
        fixture_key.update(catalog);
        fixture_key.update(&inventory[..len]);
        fixture_key.finalize(&mut key);
        let mut release = vec![0; MAX_SYSTEM_RELEASE_BYTES];
        let len = encode_system_release_with_runtime_inventory(
            generation,
            catalog,
            &inventory[..len],
            &key,
            &mut release,
        )
        .unwrap();
        let release = &release[..len];
        let mut owner =
            recover_two_role_fixture(release, &parse_system_release(release).unwrap().key_id());
        let app_domain = hosted_recovery_probe::HOSTED_TOTAL_COMPONENT_DOMAIN;
        let service_domain = hosted_recovery_probe::HOSTED_TOTAL_SECONDARY_DOMAIN;
        let app_spec = IsolationApplicationSpec::new(
            app_domain,
            ObjectId(21),
            app.artifact().version(),
            *app.artifact().digest(),
            gen_id,
            owner.policy().configuration_revision(),
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let vm = IsolationPlacement::Microvm;
        let selection = MixedPairSelection {
            application_package: APP,
            application: app_spec,
            service_package: SERVICE,
            service: TotalServicePreparationBinding::new(
                IsolationServiceBounds::new(vm, vm, vm, false, true).unwrap(),
                IsolationServiceIdentity::new(
                    service_domain,
                    ObjectId(22),
                    1,
                    provider.artifact().version(),
                    TotalMicrovmClass::MicrovmEligible,
                )
                .unwrap(),
            ),
            interface_name: RENDER,
            fingerprint: FINGERPRINT,
        };
        let mut client_ram = vec![0xa5; app.image().image_size() as usize];
        let mut service_ram = vec![0xb7; provider.image().image_size() as usize];
        let base = provider.image().image_base();
        macro_rules! prepare {
            ($selection:expr, $app:expr, $base:expr) => {
                owner.prepare_application_service(
                    $selection,
                    generation,
                    catalog,
                    PrivateImageStage {
                        image: $app,
                        backing: &mut client_ram,
                        load_base: app.image().image_base(),
                    },
                    PrivateImageStage {
                        image: provider,
                        backing: &mut service_ram,
                        load_base: $base,
                    },
                )
            };
        }
        if service_max != RuntimeIsolationPlacement::Microvm {
            assert_eq!(
                prepare!(selection, app, base).err(),
                Some(MixedPairError::ReleaseMismatch)
            );
            assert!(client_ram.iter().all(|v| *v == 0xa5));
            return;
        }
        let mut wrong = selection;
        wrong.application_package = SERVICE;
        assert_eq!(
            prepare!(wrong, &app, base).err(),
            Some(MixedPairError::ReleaseMismatch)
        );
        assert_eq!(
            prepare!(selection, &provider, base).err(),
            Some(MixedPairError::ReleaseMismatch)
        );
        wrong = selection;
        wrong.fingerprint[0] ^= 1;
        assert_eq!(
            prepare!(wrong, &app, base).err(),
            Some(MixedPairError::CatalogMismatch)
        );
        let occupied = owner
            .prepare_service(selection.service.bounds, selection.service.identity)
            .unwrap();
        assert!(matches!(
            prepare!(selection, &app, base),
            Err(MixedPairError::Admission(_))
        ));
        occupied.cancel(owner.admission_mut()).unwrap();
        assert!(client_ram.iter().all(|v| *v == 0xa5));
        assert!(service_ram.iter().all(|v| *v == 0xb7));
        // Client image was loaded before the invalid service load address.
        assert!(matches!(
            prepare!(selection, &app, base + 1),
            Err(MixedPairError::Image(_))
        ));
        assert!(client_ram.iter().chain(&service_ram).all(|v| *v == 0));
        for _ in 0..2 {
            let pair = prepare!(selection, &app, base).unwrap();
            assert_eq!(pair.application().0, app_spec);
            assert_eq!(pair.service().0.domain(), service_domain);
            assert!(core::ptr::eq(pair.application().1, app));
            assert!(core::ptr::eq(pair.service().1, provider));
            for ((bytes, entry), image) in [
                (pair.application_image(), &app),
                (pair.service_image(), &provider),
            ] {
                let mut expected = vec![0; bytes.len()];
                assert_eq!(entry, image.image().materialize(&mut expected).unwrap());
                assert_eq!(bytes, expected);
            }
            drop(pair);
            assert!(client_ram.iter().chain(&service_ram).all(|v| *v == 0));
            assert_eq!(owner.admission().running().count(), 0);
        }
        assert!(matches!(
            owner.authorize_runtime(),
            Err(mrml_kernel::TotalMicrovmRuntimeError::RequiredDomainMissing)
        ));
    }

    #[test]
    fn recovered_mixed_pair_stages_and_unwinds() {
        let fixture = hosted_recovery_probe::tests::signed_recovery_image_fixture;
        let (a, ar) = fixture(0x61, ArtifactKind::ApplicationImage);
        let (s, sr) = fixture(0x62, ArtifactKind::ServiceImage);
        let app = SignedArtifact::decode(&a)
            .unwrap()
            .verify_executable(&ar, ArtifactKind::ApplicationImage)
            .unwrap();
        let service = SignedArtifact::decode(&s)
            .unwrap()
            .verify_executable(&sr, ArtifactKind::ServiceImage)
            .unwrap();
        for maximum in [
            RuntimeIsolationPlacement::Microvm,
            RuntimeIsolationPlacement::NativeService,
        ] {
            exercise(&app, &service, maximum);
        }
    }

    #[test]
    #[ignore = "requires the independently signed development Graphics image envelopes and public roots"]
    fn recovered_signed_graphics_pair_stages_and_unwinds() {
        use std::io::Read;
        let dir =
            std::path::PathBuf::from(std::env::var_os("MRML_GRAPHICS_SIGNED_PACKAGES").unwrap());
        let read = |name, limit: usize| {
            let mut bytes = vec![];
            std::fs::File::open(dir.join(name))
                .unwrap()
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            assert!(bytes.len() <= limit);
            bytes
        };
        let root = |name, kind| {
            let bytes = read(name, LAMPORT_PUBLIC_KEY_BYTES);
            assert_eq!(bytes.len(), LAMPORT_PUBLIC_KEY_BYTES);
            TrustRoot::new(kind, Sha3_512::digest(&bytes), 1)
        };
        let (a, s) = (read("app.signed", 1 << 20), read("service.signed", 1 << 20));
        let (ar, sr) = (
            root("app.public", ArtifactKind::ApplicationImage),
            root("service.public", ArtifactKind::ServiceImage),
        );
        exercise(
            &SignedArtifact::decode(&a)
                .unwrap()
                .verify_executable(&ar, ArtifactKind::ApplicationImage)
                .unwrap(),
            &SignedArtifact::decode(&s)
                .unwrap()
                .verify_executable(&sr, ArtifactKind::ServiceImage)
                .unwrap(),
            RuntimeIsolationPlacement::Microvm,
        );
    }
}
