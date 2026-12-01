// File-backed inputs for the opt-in device-free development deployment.
// The MRML signer runs separately. This crate never opens a private key.
mod development_release {
    use super::*;
    use mrml_package_format::ComponentServicePlacement;
    use std::{fs, io::Write, path::PathBuf};

    const GENERATION: u64 = 33;

    fn location(variable: &str) -> PathBuf {
        PathBuf::from(std::env::var_os(variable).expect("explicit fixture input required"))
    }

    fn with_packaged_roles(inspect: impl FnOnce(&VerifiedExecutable<'_>, &VerifiedExecutable<'_>)) {
        let dir = location("MRML_GRAPHICS_SIGNED_PACKAGES");
        let open = |stem: &str, id, class, purpose, kind| {
            let public = |name: &str| {
                let bytes = read_fixture_file(&dir.join(name), LAMPORT_PUBLIC_KEY_BYTES);
                assert_eq!(bytes.len(), LAMPORT_PUBLIC_KEY_BYTES);
                Sha3_512::digest(&bytes)
            };
            let bytes = read_fixture_file(&dir.join(std::format!("{stem}.mrp")), 2 << 20);
            let package = mrml_package_format::parse(&bytes, true, true).unwrap();
            assert_eq!(package.key_id, public(&std::format!("{stem}-pkg.public")));
            assert_eq!((package.id, package.class), (id, class));
            let payload = package.select(purpose, "x86_64").unwrap();
            assert!(payload.raw_len <= 1 << 20);
            let mut envelope = vec![0; payload.raw_len];
            payload.decode(&mut envelope).unwrap();
            let root = TrustRoot::new(kind, public(&std::format!("{stem}.public")), 1);
            (envelope, root, package.version)
        };
        let (a, ar, av) = open(
            "app",
            APP,
            "application",
            "client",
            ArtifactKind::ApplicationImage,
        );
        let (s, sr, sv) = open(
            "service",
            SERVICE,
            "service",
            "provider",
            ArtifactKind::ServiceImage,
        );
        let app = SignedArtifact::decode(&a)
            .unwrap()
            .verify_executable(&ar, ArtifactKind::ApplicationImage)
            .unwrap();
        let provider = SignedArtifact::decode(&s)
            .unwrap()
            .verify_executable(&sr, ArtifactKind::ServiceImage)
            .unwrap();
        assert_eq!(
            (app.artifact().version(), provider.artifact().version()),
            (av, sv)
        );
        inspect(&app, &provider);
    }

    #[test]
    #[ignore = "creates unsigned development records in a new explicit fixture directory"]
    fn assemble_records_from_verified_graphics_roles() {
        let output = location("MRML_GRAPHICS_FIXTURE_RECORDS");
        with_packaged_roles(|app, provider| {
            let records = graphics_fixture_records(
                GENERATION,
                app,
                provider,
                RuntimeIsolationPlacement::Microvm,
            );
            fs::create_dir(&output).expect("records directory must be new");
            for (name, bytes) in [
                ("generation.mrmlbin", records.generation),
                ("interfaces.mrmlbin", records.catalog),
                ("runtime.mrmlbin", records.inventory),
            ] {
                let mut file = fs::File::create_new(output.join(name)).unwrap();
                file.write_all(&bytes).unwrap();
                file.sync_all().unwrap();
            }
        });
    }

    // Signature verification precedes comparison with the independently
    // supplied release root and the records reconstructed from the two PEs.
    fn matches(
        release_bytes: &[u8],
        expected_signer: &[u8; 64],
        expected: &GraphicsFixtureRecords,
    ) -> bool {
        use mrml_package_format::RuntimeInventoryView;
        let Ok(release) = parse_system_release(release_bytes) else {
            return false;
        };
        let Some(inventory) = release.runtime_inventory() else {
            return false;
        };
        let runtime = RuntimeInventoryView::decode(&expected.inventory).unwrap();
        release.key_id() == *expected_signer
            && release.generation().digest() == Sha3_512::digest(&expected.generation)
            && release.interface_catalog().digest() == Sha3_512::digest(&expected.catalog)
            && inventory.generation() == runtime.generation()
            && inventory.records().eq(runtime.records())
    }

    fn recovered_service_handoff() -> mrml_package_format::ComponentServiceLaunchHandoff {
        let release = read_fixture_file(
            &location("MRML_GRAPHICS_FIXTURE_RELEASE"),
            MAX_SYSTEM_RELEASE_BYTES,
        );
        let public = read_fixture_file(
            &location("MRML_GRAPHICS_FIXTURE_RELEASE_PUBLIC"),
            LAMPORT_PUBLIC_KEY_BYTES,
        );
        assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
        let signer = Sha3_512::digest(&public);
        let placement = RuntimeIsolationPlacement::Microvm;
        let identity = parse_system_release(&release).unwrap().identity();
        let mut handoff = None;
        with_packaged_roles(|app, provider| {
            let records = graphics_fixture_records(GENERATION, app, provider, placement);
            assert!(matches(&release, &signer, &records));
            let mut other_signer = signer;
            other_signer[0] ^= 1;
            assert!(!matches(&release, &other_signer, &records));
            let stale = graphics_fixture_records(GENERATION + 1, app, provider, placement);
            assert!(!matches(&release, &signer, &stale));
            let changed_placement = graphics_fixture_records(
                GENERATION,
                app,
                provider,
                RuntimeIsolationPlacement::NativeService,
            );
            assert!(!matches(&release, &signer, &changed_placement));
            exercise_recovered_pair(
                app,
                provider,
                placement,
                &records,
                &release,
                &signer,
                |pair| {
                    let other = mrml_package_format::SystemReleaseIdentity::from_digests(
                        *identity.content_digest(),
                        other_signer,
                        identity.runtime_inventory_digest().copied(),
                    )
                    .unwrap();
                    assert!(pair.service_handoff(other).is_none());
                    let selection = *pair.service_handoff(identity).unwrap();
                    assert_eq!(selection.placement(), ComponentServicePlacement::Microvm);
                    assert_eq!(selection.domain_object(), pair.service().0.domain().0);
                    assert_eq!(selection.interface_object(), pair.service().0.interface().0);
                    assert_eq!(selection.interface_fingerprint(), &FINGERPRINT);
                    assert_eq!(selection.consumer_artifact(), app.artifact().digest());
                    assert_eq!(selection.provider_artifact(), provider.artifact().digest());
                    if let Some(previous) = handoff.replace(selection) {
                        assert_eq!(selection, previous);
                    }
                },
            );
        });
        handoff.expect("recovered exact service route")
    }

    #[test]
    #[ignore = "requires a separately signed exact development SystemRelease and public root"]
    fn recover_external_release_for_exact_graphics_roles() {
        recovered_service_handoff();
    }

    #[test]
    #[ignore = "create a new public supervisor build input from the authenticated release"]
    fn export_recovered_service_handoff() {
        let bytes = recovered_service_handoff().encode();
        let mut file = fs::File::create_new(location("MRML_GRAPHICS_FIXTURE_HANDOFF")).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
    }
}
