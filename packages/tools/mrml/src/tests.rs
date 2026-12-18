use super::*;

#[test]
fn oracle6_requires_the_exact_host_and_compiler_revision() {
    let host = "x86_64-pc-windows-gnullvm";
    let version = format!("binary: rustc\ncommit-hash: {ORACLE6_RUSTC_COMMIT}\nhost: {host}\n");
    assert!(oracle6_rustc_matches(&version, host));
    assert!(!oracle6_rustc_matches(&version, "x86_64-unknown-linux-gnu"));
    assert!(!oracle6_rustc_matches(
        &version.replace(ORACLE6_RUSTC_COMMIT, "upstream"),
        host
    ));
    assert!(!oracle6_rustc_matches(
        &format!("{version}host: {host}\n"),
        host
    ));
    assert!(standalone_oracle6_rustc(Path::new("relative"), "rustc", host).is_err());
}

fn component(package: &str, dependencies: &[&str]) -> Component {
    Component {
        id: format!("org.mrml.{package}"),
        path: package.into(),
        cargo_package: package.into(),
        class: "TEST".into(),
        targets: vec!["WINDOWS".into(), "LINUX".into()],
        default: false,
        dependencies: dependencies.iter().map(|value| (*value).into()).collect(),
        features: Vec::new(),
        outputs: vec![format!("{package}:lib")],
        input_policy: InputCounts::default(),
        input_sites: Vec::new(),
        isolation: IsolationPolicy::default_for_kind("test"),
        rust_action: None,
    }
}

fn workspace(components: Vec<Component>) -> Workspace {
    Workspace {
        root: PathBuf::new(),
        components,
        interface_bindings: Vec::new(),
    }
}

#[test]
fn workspace_graph_validation_reports_exact_output_and_missing_action_errors() {
    let mut workspace = load_workspace().unwrap();
    let fixture = workspace
        .components
        .iter_mut()
        .find(|component| component.id == "org.mrml.library.json")
        .unwrap();
    fixture.outputs = vec!["different_name:lib".into()];
    assert_eq!(
        workspace_validation::validate(&workspace.components),
        Err("RustLibraryOutputDrift { component: org.mrml.library.json, outputs: different_name, libraries: mrml_json }".into())
    );

    assert_eq!(
        workspace_validation::validate(&[component("fixture", &[])]),
        Err("NativeActionMissing { component: org.mrml.fixture }".into())
    );
}

#[test]
#[ignore = "requires the pinned native host toolchain"]
fn cold_declared_test_compiles_and_links_restricted_provider() {
    let host = host_family().unwrap();
    let mut provider = load_workspace()
        .unwrap()
        .components
        .into_iter()
        .find(|c| c.id == "org.mrml.library.json")
        .unwrap();
    provider.id = "org.mrml.fixture.provider".into();
    provider.cargo_package = "fixture-provider".into();
    provider.dependencies.clear();
    provider.features = vec!["sample".into()];
    let action = provider.rust_action.as_mut().unwrap();
    action.crate_name = "fixture_provider".into();
    action.source = "provider.rs".into();
    action.externs.clear();
    let mut consumer = component("fixture_consumer", &["fixture-provider"]);
    let mut harness = action.clone();
    harness.crate_name = "fixture_consumer".into();
    harness.source = "consumer.rs".into();
    harness.tests.push(RustTest {
        name: "fixture_declared".into(),
        source: "declared.rs".into(),
        self_extern: false,
    });
    harness.externs.push(RustExtern {
        package: provider.cargo_package.clone(),
        crate_name: "fixture_alias".into(),
        targets: vec![host.into()],
        feature: None,
        provider_profile: "default".into(),
        test_provider_profile: Some("sample".into()),
        provider_profiles: BTreeMap::new(),
        test_only: false,
    });
    consumer.rust_action = Some(harness);
    action.feature_profiles.push(RustFeatureProfile {
        name: "sample".into(),
        targets: vec![host.into()],
        features: vec!["sample".into()],
        direct_test_consumer: Some(consumer.id.clone()),
    });

    let mut ws = workspace(vec![provider, consumer]);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    ws.root = std::env::temp_dir().join(format!("mrml-provider-{}-{nonce}", std::process::id()));
    fs::create_dir(&ws.root).unwrap();
    fs::write(
        ws.root.join("provider.rs"),
        r#"pub fn ordinary() {} #[cfg(feature="sample")] pub fn sample() -> u8 { 73 }"#,
    )
    .unwrap();
    fs::write(
        ws.root.join("consumer.rs"),
        "pub fn ordinary() { fixture_alias::ordinary(); }",
    )
    .unwrap();
    fs::write(
        ws.root.join("declared.rs"),
        "#[test] fn calls_provider() { assert_eq!(fixture_alias::sample(), 73); }",
    )
    .unwrap();

    let request = RustActionRequest {
        operation: "build",
        target: host,
        release: false,
        gpu_arch: None,
        feature_profile: "default",
        compile_env: &BTreeMap::new(),
        sanitizer: None,
        deny_warnings: false,
    };
    let root = &ws.components[1];
    let out = native_output_dir(&ws, host, default_rust_target(host).unwrap(), false).unwrap();
    let restricted = out.join("libfixture_provider__sample.rlib");
    run_rust_action(&ws, root, request).unwrap();
    assert!(out.join("libfixture_consumer.rlib").is_file());
    assert!(out.join("libfixture_provider.rlib").is_file());
    assert!(!restricted.exists());
    run_rust_action(
        &ws,
        root,
        RustActionRequest {
            operation: "test",
            ..request
        },
    )
    .unwrap();
    assert!(restricted.is_file());
    fs::remove_dir_all(&ws.root).unwrap();
}

#[test]
fn restricted_provider_profile_requires_direct_root_test_even_on_cache_hit() {
    let template = load_workspace()
        .unwrap()
        .components
        .into_iter()
        .find_map(|c| c.rust_action)
        .unwrap();
    let make = |name: &str| {
        let mut c = component(name, &[]);
        let mut action = template.clone();
        action.crate_name = name.into();
        action.crate_type = "none".into();
        action.ptx = None;
        action.externs.clear();
        action.feature_profiles.clear();
        c.rust_action = Some(action);
        c
    };
    let edge = |package: &str, profile: &str, test_only| RustExtern {
        package: package.into(),
        crate_name: package.into(),
        targets: vec!["WINDOWS".into()],
        feature: None,
        provider_profile: profile.into(),
        test_provider_profile: None,
        provider_profiles: BTreeMap::new(),
        test_only,
    };
    let mut provider = make("fixture_provider");
    let mut consumer = make("fixture_consumer");
    provider
        .rust_action
        .as_mut()
        .unwrap()
        .feature_profiles
        .push(RustFeatureProfile {
            name: "sample".into(),
            targets: vec!["WINDOWS".into()],
            features: vec![],
            direct_test_consumer: Some(consumer.id.clone()),
        });
    consumer
        .rust_action
        .as_mut()
        .unwrap()
        .externs
        .push(edge("fixture_provider", "sample", true));
    let mut other = make("other");
    let mode = RustCompileMode {
        target: "WINDOWS",
        compile_target: "x86_64-pc-windows-msvc",
        release: false,
        test: true,
        gpu_arch: None,
        compile_env: &BTreeMap::new(),
        sanitizer: None,
        deny_warnings: false,
    };
    let ws = workspace(vec![provider.clone()]);
    let key = format!("{}#WINDOWS#x86_64-pc-windows-msvc#sample#none", provider.id);
    let cache = BTreeMap::from([(key, Some(PathBuf::from("approved.rlib")))]);
    let run = |ws: &Workspace, root: &Component, test, profile, warm| {
        let mut built = if warm { cache.clone() } else { BTreeMap::new() };
        compile_rust_component(
            ws,
            root,
            &RustCompileMode { test, ..mode },
            profile,
            None,
            &mut built,
        )
        .map(|result| result.externs)
    };
    assert_eq!(
        run(&ws, &consumer, true, "default", true).unwrap(),
        ["fixture_provider=approved.rlib"]
    );
    other
        .rust_action
        .as_mut()
        .unwrap()
        .externs
        .push(edge("fixture_provider", "sample", true));
    for warm in [false, true] {
        assert!(
            run(&ws, &other, true, "default", warm)
                .unwrap_err()
                .starts_with("RestrictedProviderProfile")
        );
        assert!(
            run(&ws, &provider, false, "sample", warm)
                .unwrap_err()
                .starts_with("RestrictedProviderProfile")
        );
    }
    consumer.rust_action.as_mut().unwrap().externs[0].test_only = false;
    assert!(
        run(&ws, &consumer, false, "default", true)
            .unwrap_err()
            .starts_with("RestrictedProviderProfile")
    );
    other.rust_action.as_mut().unwrap().externs = vec![edge("fixture_consumer", "default", true)];
    let transitive = workspace(vec![provider, consumer]);
    assert!(
        run(&transitive, &other, true, "default", true)
            .unwrap_err()
            .starts_with("RestrictedProviderProfile")
    );
}

#[test]
fn declared_test_extern_uses_provider_output() {
    let output = PathBuf::from("fixture/libprovider__core.rlib");
    let provider = ComponentBuild {
        output: Some(output.clone()),
        externs: Vec::new(),
    };
    let argument = provider.extern_argument("fixture_alias").unwrap();
    let (alias, linked) = argument.split_once('=').unwrap();
    assert_eq!(alias, "fixture_alias");
    assert_eq!(Path::new(linked), output);
}

#[test]
fn output_mode_is_explicit() {
    assert_eq!(
        output_mode(&["--output".into(), "structured".into()]),
        OutputMode::Structured
    );
    assert_eq!(output_mode(&[]), OutputMode::Human);
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_status_snapshot_rendering_is_exact_and_secret_free() {
    let status = ManagedIdentityStatus {
        identity: mrml_certificate::TlsIdentityId([0x2a; 16]),
        policy_generation: 7,
        active: None,
        renewal: None,
        renewal_lease: None,
        replacement: None,
    };
    assert_eq!(
        render_certificate_status(status, OutputMode::Structured),
        "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a|policy_generation=7|generation=0|identifiers=-|health=unconfigured|renewal_source=none|renew_at=0|ari_requery_at=0|expires=0|failures=0|renewal_in_progress=false\n"
    );
    assert_eq!(
        render_certificate_status(status, OutputMode::Human),
        "TLS identity 2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a\n  policy generation: 7\n  active generation: 0\n  identifiers: -\n  renewal health: unconfigured\n"
    );
    assert!(
        cert_status_command(&[])
            .unwrap_err()
            .starts_with("CertificateStatusRouteMissing")
    );
    assert_eq!(
        decode_fixed_hex::<4>("0123abcd"),
        Some([0x01, 0x23, 0xab, 0xcd])
    );
    assert_eq!(decode_fixed_hex::<4>("0123ABCD"), None);
}

#[cfg(not(mrml_stage_zero))]
fn synthetic_account_rollover_request() -> [u8; 150] {
    // Canonical v1 account-rollover request with a synthetic payload and generations 11 and 7.
    decode_fixed_hex::<150>(concat!(
        "4d524d4c41444d310001010000000004000000000000000b000000000000",
        "000700000000000000000000000000000000a5a5a5a5a5a5a5a5a5a5a5a5",
        "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5e3fe149a5f3202846855",
        "a4f504aa123062439f41c9ff869d743e698d0e9918980000001600000000",
        "000000000000000073796e7468657469632d6163636f756e742d706c616e",
    ))
    .unwrap()
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn offline_account_plan_request_size_limit_counts_bytes() {
    use mrml_certificate::{
        AdministrationRequest, MAX_ADMINISTRATION_PAYLOAD_BYTES, decode_administration_request,
        encode_administration_request,
    };

    let original = synthetic_account_rollover_request();
    let request = decode_administration_request(&original).unwrap();
    // The payload is opaque. Use two-byte UTF-8 scalars to exercise the byte limit.
    let payload = "é".repeat(MAX_ADMINISTRATION_PAYLOAD_BYTES / 2);
    let mut bytes = [0; 4097];
    let length = encode_administration_request(
        AdministrationRequest {
            payload: payload.as_bytes(),
            ..request
        },
        &mut bytes,
    )
    .unwrap();
    assert_eq!(length, 4096);

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-account-plan-size-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("account-only.request");
    let saved_request = path.to_str().unwrap();
    fs::write(&path, &bytes[..length]).unwrap();
    let accepted = inspect_account_rollover_plan_file(saved_request);

    bytes[length] = b'x';
    fs::write(&path, bytes).unwrap();
    let refused = cert_command(&[
        "account-rollover-plan".into(),
        "--request".into(),
        saved_request.into(),
        "--output".into(),
        "structured".into(),
    ]);
    fs::remove_file(&path).unwrap();
    fs::remove_dir(&directory).unwrap();

    assert_eq!(
        render_account_rollover_plan(accepted.unwrap(), OutputMode::Structured),
        concat!(
            "cert-account-rollover-plan|version=1|operation=account-rollover|scope=account-only",
            "|certificate_renewal=out-of-scope|request_generation=11|policy_generation=7",
        ),
    );
    assert_eq!(
        refused,
        Err("CertificateAccountPlanUnreadable { detail: Size(4097) }".into()),
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_plan_preflight_checks_both_declared_generations() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-account-preflight-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let valid = directory.join("account-only.request");
    let malformed = directory.join("malformed.request");
    let bytes = synthetic_account_rollover_request();
    let mut malformed_bytes = bytes;
    malformed_bytes[0] = 0;
    fs::write(&valid, bytes).unwrap();
    fs::write(&malformed, malformed_bytes).unwrap();

    let check = |path: &Path, request: &str, policy: &str, output: &str| {
        cert_command(&[
            "account-rollover-plan".into(),
            "--preflight".into(),
            path.to_str().unwrap().into(),
            "--expected-request-generation".into(),
            request.into(),
            "--expected-policy-generation".into(),
            policy.into(),
            "--output".into(),
            output.into(),
        ])
    };
    for output in ["human", "structured"] {
        assert_eq!(check(&valid, "11", "7", output), Ok(()));
        assert_eq!(
            check(&valid, "12", "7", output),
            Err("CertificateAccountPlanGenerationMismatch { field: request_generation, expected: 12, declared: 11 }".into()),
        );
        assert_eq!(
            check(&valid, "11", "6", output),
            Err("CertificateAccountPlanGenerationMismatch { field: policy_generation, expected: 6, declared: 7 }".into()),
        );
        assert_eq!(
            check(&malformed, "12", "7", output),
            Err("CertificateAccountPlanRejected { detail: InvalidEncoding }".into()),
        );
        assert_eq!(
            check(&valid, "11", "0", output),
            Err("CertificateGenerationInvalid".into()),
        );
    }
    assert_eq!(fs::read(&valid).unwrap(), bytes);
    assert_eq!(fs::read(&malformed).unwrap(), malformed_bytes);
    fs::remove_file(&valid).unwrap();
    fs::remove_file(&malformed).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_plan_preflight_rejects_empty_and_conflicting_pins_before_reading() {
    let base = [
        "account-rollover-plan",
        "--preflight",
        "", // An input read would fail before any report.
        "--expected-request-generation",
        "11",
        "--expected-policy-generation",
        "7",
    ];
    let first = "ddaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44";
    let second = "89d445e6dd34b55ab09e9de598059573f509d234e5f686f7dda8c1eb42ddc02a";
    for mode in ["human", "structured"] {
        let run = |pin_args: &[&str]| {
            let args = base
                .iter()
                .chain(pin_args)
                .chain(&["--output", mode])
                .map(|arg| (*arg).to_owned())
                .collect::<Vec<_>>();
            cert_command(&args)
        };
        assert_eq!(
            run(&["--expected-digest", ""]),
            Err("CertificateAccountPlanExpectedDigestInvalid".into()),
        );
        let error = run(&["--expected-digest", first, "--expected-digest", second]).unwrap_err();
        assert!(error.starts_with("CertificateAccountPlanUsage {"), "{error}");
    }
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_plan_preflight_pins_exact_bytes_with_matching_generations() {
    use mrml_certificate::{AdministrationRequest, decode_administration_request, encode_administration_request};

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-account-preflight-pin-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let original = directory.join("reviewed.request");
    let edited = directory.join("edited.request");
    let original_bytes = synthetic_account_rollover_request();
    let request = decode_administration_request(&original_bytes).unwrap();
    let mut edited_bytes = [0; 256];
    let length = encode_administration_request(
        AdministrationRequest { payload: b"synthetic-edited-plan", ..request },
        &mut edited_bytes,
    )
    .unwrap();
    fs::write(&original, original_bytes).unwrap();
    fs::write(&edited, &edited_bytes[..length]).unwrap();

    let pin = "ddaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44";
    let run = |path: &Path, output: &str, digest: Option<&str>| {
        let mut args = vec![
            "account-rollover-plan".into(),
            "--preflight".into(),
            path.to_str().unwrap().into(),
            "--expected-request-generation".into(),
            "11".into(),
            "--expected-policy-generation".into(),
            "7".into(),
        ];
        if let Some(digest) = digest {
            args.extend(["--expected-digest".into(), digest.into()]);
        }
        args.extend(["--output".into(), output.into()]);
        cert_command(&args)
    };
    for output in ["human", "structured"] {
        assert_eq!(run(&original, output, Some(pin)), Ok(()));
        assert_eq!(run(&edited, output, None), Ok(()));
        assert_eq!(
            run(&edited, output, Some(pin)),
            Err("CertificateAccountPlanDigestMismatch".into()),
        );
        for malformed in ["abcd", &pin.to_ascii_uppercase()] {
            assert_eq!(
                run(&original, output, Some(malformed)),
                Err("CertificateAccountPlanExpectedDigestInvalid".into()),
            );
        }
    }
    assert_eq!(fs::read(&original).unwrap(), original_bytes);
    assert_eq!(fs::read(&edited).unwrap(), edited_bytes[..length]);
    fs::remove_file(&original).unwrap();
    fs::remove_file(&edited).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_plan_preflight_refuses_ineligible_scope_even_with_exact_digest() {
    use mrml_certificate::{
        AdministrationClass, AdministrationCodecError, decode_administration_request,
    };

    let original = synthetic_account_rollover_request();
    let mut renewal = original;
    renewal[10] = 2; // MRMLADM1 Identity class.
    renewal[15] = 2; // IDENTITY_RENEW in certificate lifecycle v1.
    renewal[32] = 9; // Nonzero synthetic identity.
    let declared = decode_administration_request(&renewal).unwrap();
    assert_eq!(declared.class, AdministrationClass::Identity);
    assert_eq!((declared.request_generation, declared.policy_generation), (11, 7));

    let mut unknown_class = original;
    unknown_class[10] = 0;
    let mut account_with_identity = original;
    account_with_identity[32] = 9;
    let cases = [
        (
            renewal,
            "75a0e4f60f80ce05081624356687f300ea71afde3978ae7cfcec1554af9a721f",
            AdministrationCodecError::InvalidOperation,
        ),
        (
            unknown_class,
            "58e84b051277dea525dfdab0ead5b9402de2083684173bb2161d33e50578ddc3",
            AdministrationCodecError::InvalidClass,
        ),
        (
            account_with_identity,
            "575730f7753db56066963b537b57a8df05b7ef25d258b17c9305d1f66d985a59",
            AdministrationCodecError::InvalidIdentity,
        ),
    ];

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("mrml-preflight-scope-{}-{suffix}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("candidate.request");
    for (bytes, digest, detail) in cases {
        assert_eq!(mrml_certificate::inspect_account_rollover_plan(&bytes), Err(detail));
        fs::write(&path, bytes).unwrap();
        for output in ["human", "structured"] {
            let result = cert_command(&[
                "account-rollover-plan".into(),
                "--preflight".into(),
                path.to_str().unwrap().into(),
                "--expected-request-generation".into(),
                "11".into(),
                "--expected-policy-generation".into(),
                "7".into(),
                "--expected-digest".into(),
                digest.into(),
                "--output".into(),
                output.into(),
            ]);
            assert_eq!(
                result,
                Err(format!("CertificateAccountPlanRejected {{ detail: {detail:?} }}")),
            );
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::remove_file(&path).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_rollover_plan_structured_summary_has_versioned_public_fields() {
    let plan =
        mrml_certificate::inspect_account_rollover_plan(&synthetic_account_rollover_request())
            .unwrap();
    assert_eq!(
        render_account_rollover_plan(plan, OutputMode::Structured),
        concat!(
            "cert-account-rollover-plan|version=1|operation=account-rollover|scope=account-only",
            "|certificate_renewal=out-of-scope|request_generation=11|policy_generation=7",
        )
    );
    assert_eq!(
        render_account_rollover_plan(plan, OutputMode::Human),
        concat!(
            "operation=account-rollover scope=account-only certificate_renewal=out-of-scope ",
            "request_generation=11 policy_generation=7 ",
            "request_sha256=ddaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44",
        )
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn account_rollover_plan_inspects_without_a_certificate_snapshot() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-account-plan-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let request = directory.join("account-only.request");
    let snapshot = directory.join("identity-status.snapshot");
    fs::write(&request, synthetic_account_rollover_request()).unwrap();
    let mut args = vec![
        "account-rollover-plan".into(),
        "--request".into(),
        request.to_str().unwrap().into(),
    ];
    let human = cert_command(&args);
    args.extend(["--output".into(), "structured".into()]);
    let structured = cert_command(&args);
    let status = cert_command(&[
        "status".into(),
        "--snapshot".into(),
        snapshot.to_str().unwrap().into(),
        "--output".into(),
        "structured".into(),
    ]);
    assert!(!snapshot.exists());
    fs::remove_file(&request).unwrap();
    fs::remove_dir(&directory).unwrap();

    assert_eq!(human, Ok(()));
    assert_eq!(structured, Ok(()));
    let error = status.unwrap_err();
    assert!(
        error.starts_with("CertificateStatusSnapshotUnreadable {"),
        "{error}"
    );
}

#[cfg(not(mrml_stage_zero))]
fn certificate_status_with_staged_replacement() -> ManagedIdentityStatus {
    let bytes = decode_fixed_hex::<299>(concat!(
        // status wire version 1 and all four record flags.
        "4d524d4c435354310001000f0000012b",
        // identity and policy generation.
        "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a0000000000000007",
        // active generation, public digests and key identity.
        "0000000000000003121212121212121212121212121212121212121212121212",
        "1212121212121212131313131313131313131313131313131313131313131313",
        "1313131313131313141414141414141414141414141414141414141414141414",
        "1414141414141414",
        // active validity, directory generation, profile and DNS name.
        "000000000000000a0000000000000064000000000000000507636c6173736963",
        "0101000b6769742e6578616d706c65",
        // current renewal schedule.
        "00000000000000030541512e4167010200000000000000000050000000000000",
        "003c0000000000000064",
        // current lease.
        "00000000000000030000000000000009000000000000005a",
        // staged renewal schedule.
        "00000000000000040541772e424102010000000000000000008c000000000000",
        "007800000000000000a0",
    ))
    .unwrap();
    decode_managed_identity_status(&bytes).unwrap()
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn offline_certificate_commands_reject_the_other_record_type() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-cert-record-type-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let request = directory.join("account-only.request");
    let snapshot = directory.join("identity-status.snapshot");
    fs::write(&request, synthetic_account_rollover_request()).unwrap();
    let mut bytes = [0u8; MAX_MANAGED_STATUS_BYTES];
    let length = mrml_certificate::encode_managed_identity_status(
        certificate_status_with_staged_replacement(),
        &mut bytes,
    )
    .unwrap();
    fs::write(&snapshot, &bytes[..length]).unwrap();

    let status = cert_command(&[
        "status".into(),
        "--snapshot".into(),
        request.to_str().unwrap().into(),
        "--output".into(),
        "structured".into(),
    ]);
    let plan = cert_command(&[
        "account-rollover-plan".into(),
        "--request".into(),
        snapshot.to_str().unwrap().into(),
        "--output".into(),
        "structured".into(),
    ]);
    fs::remove_file(&request).unwrap();
    fs::remove_file(&snapshot).unwrap();
    fs::remove_dir(&directory).unwrap();

    assert_eq!(
        status,
        Err("CertificateStatusSnapshotInvalid { detail: Malformed }".into())
    );
    assert_eq!(
        plan,
        Err("CertificateAccountPlanRejected { detail: InvalidEncoding }".into())
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn offline_account_and_status_reports_keep_schedule_scope_independent() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-cert-report-matrix-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let request = directory.join("account-only.request");
    let snapshot = directory.join("identity-status.snapshot");
    let request_bytes = synthetic_account_rollover_request();
    fs::write(&request, request_bytes).unwrap();

    let identity = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a";
    for (has_active, has_schedule) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut status = certificate_status_with_staged_replacement();
        if !has_active {
            status.active = None;
        }
        if !has_schedule {
            status.renewal = None;
        }
        status.renewal_lease = None;
        status.replacement = None;
        let mut bytes = [0u8; MAX_MANAGED_STATUS_BYTES];
        let length = mrml_certificate::encode_managed_identity_status(status, &mut bytes).unwrap();
        fs::write(&snapshot, &bytes[..length]).unwrap();

        let plan = inspect_account_rollover_plan_file(request.to_str().unwrap()).unwrap();
        assert_eq!(
            render_account_rollover_plan(plan, OutputMode::Human),
            concat!(
                "operation=account-rollover scope=account-only certificate_renewal=out-of-scope ",
                "request_generation=11 policy_generation=7 ",
                "request_sha256=ddaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44",
            ),
        );
        assert_eq!(
            render_account_rollover_plan(plan, OutputMode::Structured),
            concat!(
                "cert-account-rollover-plan|version=1|operation=account-rollover|scope=account-only",
                "|certificate_renewal=out-of-scope|request_generation=11|policy_generation=7",
            ),
        );

        let status = read_certificate_status_snapshot(snapshot.to_str().unwrap()).unwrap();
        let (generation, names) = if has_active { (3, "git.example") } else { (0, "-") };
        let (health, schedule_fields) = if has_schedule {
            ("warning", "renewal_source=ari|renew_at=80|ari_requery_at=60|expires=100")
        } else {
            ("unconfigured", "renewal_source=none|renew_at=0|ari_requery_at=0|expires=0")
        };
        let human = render_certificate_status(status, OutputMode::Human);
        assert!(human.lines().any(|line| line == format!("  active generation: {generation}")));
        assert!(human.lines().any(|line| line == format!("  renewal health: {health}")));
        assert_eq!(
            human.lines().find(|line| line.starts_with("  expires:")),
            has_active.then_some("  expires: 100"),
        );
        assert_eq!(
            render_certificate_status(status, OutputMode::Structured),
            format!(
                "cert-status|status=PASS|identity={identity}|policy_generation=7|generation={generation}|identifiers={names}|health={health}|{schedule_fields}|failures=0|renewal_in_progress=false\n"
            ),
        );
        assert_eq!(fs::read(&snapshot).unwrap(), bytes[..length]);
        assert_eq!(fs::read(&request).unwrap(), request_bytes);
    }

    fs::remove_file(&request).unwrap();
    fs::remove_file(&snapshot).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn offline_account_plan_keeps_snapshot_identity_separate() {
    use mrml_certificate::{
        TlsIdentityId, decode_administration_request, encode_managed_identity_status,
    };

    let request_bytes = synthetic_account_rollover_request();
    let declaration = decode_administration_request(&request_bytes).unwrap();
    assert_eq!(declaration.identity, [0; 16]);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-cert-report-identity-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let request = directory.join("account-only.request");
    fs::write(&request, request_bytes).unwrap();
    let plan = inspect_account_rollover_plan_file(request.to_str().unwrap()).unwrap();
    let account_report = concat!(
        "cert-account-rollover-plan|version=1|operation=account-rollover|scope=account-only",
        "|certificate_renewal=out-of-scope|request_generation=11|policy_generation=7",
    );
    assert_eq!(
        render_account_rollover_plan(plan, OutputMode::Structured),
        account_report,
    );

    let source = certificate_status_with_staged_replacement();
    for (name, byte, expected_identity) in [
        ("expected.snapshot", 0x2a, "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a"),
        ("other.snapshot", 0x3b, "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b"),
    ] {
        let snapshot = directory.join(name);
        let identity = TlsIdentityId([byte; 16]);
        let mut renewal = source.renewal.unwrap();
        renewal.identity = identity;
        let status = ManagedIdentityStatus {
            identity,
            policy_generation: declaration.policy_generation,
            active: None,
            renewal: Some(renewal),
            renewal_lease: None,
            replacement: None,
        };
        let mut bytes = [0u8; MAX_MANAGED_STATUS_BYTES];
        let length = encode_managed_identity_status(status, &mut bytes).unwrap();
        fs::write(&snapshot, &bytes[..length]).unwrap();
        let decoded = read_certificate_status_snapshot(snapshot.to_str().unwrap()).unwrap();
        fs::remove_file(&snapshot).unwrap();
        assert_eq!(
            render_certificate_status(decoded, OutputMode::Structured),
            format!(
                concat!(
                    "cert-status|status=PASS|identity={}|policy_generation=7|generation=0|",
                    "identifiers=-|health=warning|renewal_source=ari|renew_at=80|",
                    "ari_requery_at=60|expires=100|failures=0|renewal_in_progress=false\n",
                ),
                expected_identity,
            ),
        );
    }
    let missing_snapshot = directory.join("missing.snapshot");
    let missing = cert_command(&[
        "status".into(),
        "--snapshot".into(),
        missing_snapshot.to_str().unwrap().into(),
        "--output".into(),
        "structured".into(),
    ]);
    assert!(
        missing
            .unwrap_err()
            .starts_with("CertificateStatusSnapshotUnreadable {")
    );
    assert_eq!(fs::read(&request).unwrap(), request_bytes);
    let plan = inspect_account_rollover_plan_file(request.to_str().unwrap()).unwrap();
    assert_eq!(
        render_account_rollover_plan(plan, OutputMode::Structured),
        account_report,
    );
    fs::remove_file(&request).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_status_human_separates_staged_replacement_generation() {
    let status = certificate_status_with_staged_replacement();
    let active = status.active.unwrap();
    let current = status.renewal.unwrap();
    let lease = status.renewal_lease.unwrap();
    let staged = status.replacement.unwrap();
    assert_eq!((active.generation, active.not_after), (3, 100));
    assert_eq!((current.identity_generation, current.renew_at_unix), (3, 80));
    assert_eq!((lease.identity_generation, lease.lease_generation), (3, 9));
    assert_eq!((staged.identity_generation, staged.not_after_unix), (4, 160));
    assert_eq!(
        render_certificate_status(status, OutputMode::Human),
        concat!(
            "TLS identity 2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a\n",
            "  policy generation: 7\n",
            "  active generation: 3\n",
            "  identifiers: git.example\n",
            "  renewal health: warning\n",
            "  leaf SPKI SHA-256: 1313131313131313131313131313131313131313131313131313131313131313\n",
            "  chain SHA-256: 1212121212121212121212121212121212121212121212121212121212121212\n",
            "  expires: 100\n",
            "  profile: classic\n",
            "  staged replacement generation: 4\n",
        )
    );
    assert_eq!(
        render_certificate_status(status, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=3|identifiers=git.example|health=warning",
            "|renewal_source=ari|renew_at=80|ari_requery_at=60|expires=100|failures=0",
            "|renewal_in_progress=true\n",
        )
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_status_snapshot_reload_clears_the_saved_plan() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-cert-status-reload-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("identity-status.snapshot");
    let snapshot_path = path.to_str().unwrap();
    let mut saved = certificate_status_with_staged_replacement();
    saved.renewal_lease = None;
    saved.replacement = None;
    let mut bytes = [0u8; MAX_MANAGED_STATUS_BYTES];
    let length = mrml_certificate::encode_managed_identity_status(saved, &mut bytes).unwrap();
    fs::write(&path, &bytes[..length]).unwrap();
    let planned = read_certificate_status_snapshot(snapshot_path).unwrap();

    saved.renewal = None;
    let length = mrml_certificate::encode_managed_identity_status(saved, &mut bytes).unwrap();
    fs::write(&path, &bytes[..length]).unwrap();
    let unplanned = read_certificate_status_snapshot(snapshot_path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::remove_dir(&directory).unwrap();

    assert_eq!(planned.identity.0, unplanned.identity.0);
    assert!(planned.active == unplanned.active, "the active descriptor changed");
    assert_eq!(unplanned.active.unwrap().not_after, 100);
    assert_eq!(planned.renewal.unwrap().renew_at_unix, 80);
    assert!(unplanned.renewal.is_none());
    let planned_human = render_certificate_status(planned, OutputMode::Human);
    let unplanned_human = render_certificate_status(unplanned, OutputMode::Human);
    assert!(planned_human.lines().any(|line| line == "  expires: 100"));
    assert!(planned_human.lines().any(|line| line == "  renewal health: warning"));
    assert!(unplanned_human.lines().any(|line| line == "  expires: 100"));
    assert!(unplanned_human.lines().any(|line| line == "  renewal health: unconfigured"));
    assert_eq!(
        render_certificate_status(planned, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=3|identifiers=git.example|health=warning",
            "|renewal_source=ari|renew_at=80|ari_requery_at=60|expires=100|failures=0",
            "|renewal_in_progress=false\n",
        )
    );
    assert_eq!(
        render_certificate_status(unplanned, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=3|identifiers=git.example|health=unconfigured",
            "|renewal_source=none|renew_at=0|ari_requery_at=0|expires=0|failures=0",
            "|renewal_in_progress=false\n",
        )
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_status_keeps_renewal_deadline_absent_for_an_active_certificate() {
    let mut saved = certificate_status_with_staged_replacement();
    saved.renewal = None;
    saved.renewal_lease = None;
    saved.replacement = None;

    let mut bytes = [0u8; MAX_MANAGED_STATUS_BYTES];
    let written = mrml_certificate::encode_managed_identity_status(saved, &mut bytes).unwrap();
    let status = decode_managed_identity_status(&bytes[..written]).unwrap();
    assert_eq!(status.active.unwrap().not_after, 100);
    assert!(status.renewal.is_none());

    let human = render_certificate_status(status, OutputMode::Human);
    assert!(human.lines().any(|line| line == "  expires: 100"));
    assert!(human.lines().any(|line| line == "  renewal health: unconfigured"));
    assert_eq!(
        render_certificate_status(status, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=3|identifiers=git.example|health=unconfigured",
            "|renewal_source=none|renew_at=0|ari_requery_at=0|expires=0|failures=0",
            "|renewal_in_progress=false\n",
        )
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_status_reports_saved_schedule_without_an_active_descriptor() {
    let mut status = certificate_status_with_staged_replacement();
    status.active = None;
    status.renewal_lease = None;
    status.replacement = None;
    let mut renewal = status.renewal.unwrap();
    renewal.source = RenewalSource::LifetimeFallback;
    status.renewal = Some(renewal);

    let human = render_certificate_status(status, OutputMode::Human);
    assert!(human.lines().any(|line| line == "  active generation: 0"));
    assert!(human.lines().any(|line| line == "  renewal health: warning"));
    assert!(!human.lines().any(|line| line.starts_with("  expires:")));
    assert_eq!(
        render_certificate_status(status, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=0|identifiers=-|health=warning",
            "|renewal_source=lifetime-fallback|renew_at=80|ari_requery_at=60",
            "|expires=100|failures=0|renewal_in_progress=false\n",
        )
    );

    status.renewal = None;
    let human = render_certificate_status(status, OutputMode::Human);
    assert!(human.lines().any(|line| line == "  renewal health: unconfigured"));
    assert!(!human.lines().any(|line| line.starts_with("  expires:")));
    assert_eq!(
        render_certificate_status(status, OutputMode::Structured),
        concat!(
            "cert-status|status=PASS|identity=2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            "|policy_generation=7|generation=0|identifiers=-|health=unconfigured",
            "|renewal_source=none|renew_at=0|ari_requery_at=0|expires=0|failures=0",
            "|renewal_in_progress=false\n",
        )
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_backup_receipt_rendering_is_exact() {
    let receipt = BackupTransferReceipt {
        state: BackupTransferReceiptState::Verified,
        purpose: mrml_certificate::BackupTransferPurpose::VerifyOnly,
        transfer_generation: 11,
        policy_generation: 7,
        accepted_bytes: 4097,
        total_bytes: 4097,
        record_count: 2,
        backup_digest: [0x5c; 32],
    };
    assert_eq!(
        render_backup_receipt(receipt, OutputMode::Structured),
        "cert-backup|status=PASS|state=verified|transfer_generation=11|policy_generation=7|accepted_bytes=4097|total_bytes=4097|records=2|digest=5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c\n"
    );
    assert_eq!(parse_nonzero_generation("1"), Ok(1));
    assert!(parse_nonzero_generation("0").is_err());
}
#[test]
fn release_frontend_accepts_only_canonical_operations() {
    let workspace = workspace(Vec::new());
    assert!(
        release_command(&workspace, &[])
            .unwrap_err()
            .starts_with("ReleaseUsageError")
    );
    assert!(
        release_command(&workspace, &["create".into()])
            .unwrap_err()
            .starts_with("ReleaseUsageError")
    );
    assert!(
        release_command(&workspace, &["publish".into()])
            .unwrap_err()
            .starts_with("ReleaseUsageError")
    );
}

fn runtime_policy(kind: &str, package: &str, body: &str) -> IsolationPolicy {
    let manifest = format!("[manifest]\nformat = \"mrml\"\nversion = 2\n\n[isolation]\n{body}");
    let document = manifest::Document::parse(manifest.as_bytes()).unwrap();
    IsolationPolicy::parse(&document, kind, package).unwrap()
}

#[test]
fn runtime_inventory_is_derived_from_exact_manifest_classification() {
    let mut application = component("app.runtime", &[]);
    application.isolation = runtime_policy(
        "application",
        &application.id,
        "default = \"native-process\"\nminimum = \"native-process\"\nmaximum = \"microvm\"\nsupported = [\"native-process\", \"microvm\"]\nruntime_class = \"microvm-eligible\"\nmust_run = true\n",
    );
    let digest = [0x52; 64];
    let records = [SystemGenerationDigestRecord {
        package_id: application.id.as_str(),
        version: 9,
        artifact_digest: &digest,
    }];
    let mut generation = [0; 256];
    let generation_length = encode_system_generation(41, &records, &mut generation).unwrap();

    let encoded = derive_runtime_inventory(
        &workspace(vec![application]),
        &generation[..generation_length],
    )
    .unwrap();
    let inventory = RuntimeInventoryView::decode(&encoded).unwrap();
    let record = inventory.records().next().unwrap();
    assert_eq!(inventory.generation(), 41);
    assert_eq!(record.package_id, "org.mrml.app.runtime");
    assert_eq!(record.version, 9);
    assert_eq!(*record.artifact_digest, digest);
    assert_eq!(record.class, RuntimeIsolationClass::MicrovmEligible);
    assert!(record.must_run);
    assert_eq!(record.preferred, RuntimeIsolationPlacement::NativeProcess);
    assert_eq!(record.minimum, RuntimeIsolationPlacement::NativeProcess);
    assert_eq!(record.maximum, RuntimeIsolationPlacement::Microvm);
    assert_ne!(
        record.supported & RuntimeIsolationPlacement::NativeProcess.bit(),
        0
    );
    assert_ne!(
        record.supported & RuntimeIsolationPlacement::Microvm.bit(),
        0
    );
    assert_eq!(record.reason, "");
}

#[test]
fn checked_in_services_are_classified_in_total_release_inventory() {
    let workspace = load_workspace().unwrap();
    let mut services: Vec<_> = workspace
        .components
        .iter()
        .filter(|component| {
            (component.path.starts_with("packages/services/")
                && component.class == "MRML_NATIVE")
                || component.id == "org.mrml.system.service-image"
        })
        .collect();
    services.sort_unstable_by_key(|component| component.id.as_str());
    assert!(services.len() >= 9);
    let digest = [0x5a; 64];
    let records: Vec<_> = services
        .iter()
        .map(|component| SystemGenerationDigestRecord {
            package_id: component.id.as_str(),
            version: 1,
            artifact_digest: &digest,
        })
        .collect();
    let mut generation = [0; 8192];
    let bytes = encode_system_generation(7, &records, &mut generation).unwrap();
    let inventory = derive_runtime_inventory(&workspace, &generation[..bytes]).unwrap();
    let view = RuntimeInventoryView::decode(&inventory).unwrap();
    assert_eq!(view.records().count(), services.len());
    let storage = view
        .records()
        .find(|record| record.package_id == "org.mrml.service.storage")
        .unwrap();
    assert_eq!(storage.class, RuntimeIsolationClass::UnsupportedBlocker);
    assert!(storage.must_run);
    assert_ne!(storage.reason, "");
    let display = view
        .records()
        .find(|record| record.package_id == "org.mrml.service.compositor")
        .unwrap();
    assert_eq!(display.class, RuntimeIsolationClass::MicrovmEligible);
    assert!(display.must_run);
}

#[test]
fn runtime_inventory_rejects_unclassified_generation_members() {
    let application = component("app.unclassified", &[]);
    let digest = [0x63; 64];
    let records = [SystemGenerationDigestRecord {
        package_id: application.id.as_str(),
        version: 1,
        artifact_digest: &digest,
    }];
    let mut generation = [0; 256];
    let generation_length = encode_system_generation(7, &records, &mut generation).unwrap();
    assert_eq!(
        derive_runtime_inventory(
            &workspace(vec![application]),
            &generation[..generation_length],
        )
        .unwrap_err(),
        "RuntimeInventoryClassificationMissing { package: org.mrml.app.unclassified }"
    );
}

#[test]
fn general_release_cli_consumes_one_use_key_and_verifies_explicit_root() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-system-release-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let generation_path = directory.join("generation.bin");
    let catalog_path = directory.join("catalog.bin");
    let runtime_path = directory.join("runtime.bin");
    let private_path = directory.join("release.private");
    let public_path = directory.join("release.public");
    let release_path = directory.join("system.mrs");
    let records = [SystemGenerationDigestRecord {
        package_id: "org.mrml.zstd",
        version: 3,
        artifact_digest: &[0x31; 64],
    }];
    let mut generation = [0; 128];
    let generation_length = encode_system_generation(4, &records, &mut generation).unwrap();
    let requirement = ComponentInterfaceRequirement::exact(
        "org.mrml.zim",
        "org.mrml.interface.compression.zstd",
        3,
        [0x6a; 32],
    )
    .unwrap();
    let provider = ComponentInterfaceProvider::exact(
        "org.mrml.zstd",
        "org.mrml.interface.compression.zstd",
        3,
        [0x6a; 32],
        ComponentProviderForms::MICROVM,
    )
    .unwrap();
    let mut catalog = [0; 256];
    let catalog_length =
        encode_interface_catalog(4, &[requirement], &[provider], &mut catalog).unwrap();
    let runtime_record = RuntimeInventoryRecord {
        package_id: "org.mrml.zstd",
        version: 3,
        artifact_digest: &[0x31; 64],
        class: RuntimeIsolationClass::MicrovmEligible,
        must_run: true,
        preferred: RuntimeIsolationPlacement::NativeService,
        minimum: RuntimeIsolationPlacement::NativeService,
        maximum: RuntimeIsolationPlacement::Microvm,
        supported: RuntimeIsolationPlacement::NativeService.bit()
            | RuntimeIsolationPlacement::Microvm.bit(),
        reason: "",
    };
    let mut runtime = [0; 256];
    let runtime_length = encode_runtime_inventory(4, &[runtime_record], &mut runtime).unwrap();
    fs::write(&generation_path, &generation[..generation_length]).unwrap();
    fs::write(&catalog_path, &catalog[..catalog_length]).unwrap();
    fs::write(&runtime_path, &runtime[..runtime_length]).unwrap();
    let private = vec![0x73; LAMPORT_PRIVATE_KEY_BYTES];
    let mut public = vec![0; LAMPORT_PUBLIC_KEY_BYTES];
    lamport_public_key(&private, &mut public).unwrap();
    fs::write(&private_path, &private).unwrap();
    fs::write(&public_path, &public).unwrap();
    let workspace = workspace(Vec::new());
    release_command(
        &workspace,
        &[
            "system-create".into(),
            generation_path.to_string_lossy().into_owned(),
            catalog_path.to_string_lossy().into_owned(),
            runtime_path.to_string_lossy().into_owned(),
            private_path.to_string_lossy().into_owned(),
            release_path.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();
    assert!(!private_path.exists());
    assert!(
        parse_system_release(&fs::read(&release_path).unwrap())
            .unwrap()
            .runtime_inventory()
            .is_some()
    );
    release_command(
        &workspace,
        &[
            "system-verify".into(),
            release_path.to_string_lossy().into_owned(),
            public_path.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();
    public[0] ^= 1;
    fs::write(&public_path, &public).unwrap();
    assert_eq!(
        release_command(
            &workspace,
            &[
                "system-verify".into(),
                release_path.to_string_lossy().into_owned(),
                public_path.to_string_lossy().into_owned(),
            ],
        ),
        Err("SystemReleaseTrustRootMismatch".into())
    );
    fs::remove_dir_all(directory).unwrap();
}
#[test]
fn selector_ignores_option_values() {
    let args = vec![
        "build".into(),
        "org.mrml.compiler.core".into(),
        "--output".into(),
        "structured".into(),
    ];
    assert_eq!(selector(&args), Some("org.mrml.compiler.core"));
}
#[test]
fn structured_cleaning_is_bounded_to_delimiters() {
    assert_eq!(clean("a|b=c\n"), "a_b_c");
}
#[test]
fn native_declarations_are_canonicalized() {
    assert_eq!(split_declaration("z,a,z"), ["a", "z"]);
    assert!(split_declaration("").is_empty());
}
#[test]
fn rust_actions_reject_escaping_paths_and_invalid_crate_names() {
    assert!(safe_relative_path("packages/libraries/math/src/lib.rs"));
    assert!(!safe_relative_path(
        "packages/libraries/math/../crypto/src/lib.rs"
    ));
    assert!(!safe_relative_path("C:/outside.rs"));
    assert!(rust_identifier("mrml_math"));
    assert!(!rust_identifier("../mrml-math"));
    assert!(rust_output_name("mrml-git"));
    assert!(!rust_output_name("../mrml-git"));
}
#[test]
fn package_identity_is_distinct_from_cargo_and_crate_identity() {
    assert!(mrml_package_identifier("org.mrml.zstd"));
    assert!(mrml_package_identifier("org.mrml.system.vmm-kvm"));
    assert!(!mrml_package_identifier("mrml-zstd"));
    assert!(!mrml_package_identifier("org.mrml.mrml_zstd"));
    assert!(!mrml_package_identifier("org.mrml.Zstd"));
    assert!(!mrml_package_identifier("org.mrml.zstd-"));
}
#[test]
fn rust_target_variants_are_allowlisted_and_extension_exact() {
    assert_eq!(
        default_rust_target("MRML_NATIVE").unwrap(),
        "x86_64-unknown-none"
    );
    assert_eq!(rust_binary_extension("x86_64-unknown-uefi"), ".efi");
    assert_eq!(rust_binary_extension("x86_64-unknown-linux-gnu"), "");
    assert_eq!(default_rust_target("UEFI").unwrap(), "x86_64-unknown-uefi");
    let cuda_target = default_rust_target("CUDA").unwrap();
    let linux_output = native_output_dir(
        &workspace(Vec::new()),
        "LINUX",
        "x86_64-unknown-linux-gnu",
        false,
    )
    .unwrap();
    assert_eq!(
        linux_output,
        PathBuf::from("target/mrml-native/linux/debug")
    );
    assert_ne!(linux_output, PathBuf::from("target/mrml"));
    assert_eq!(
        native_output_dir(&workspace(Vec::new()), "CUDA", cuda_target, false).unwrap(),
        PathBuf::from("target")
            .join("mrml-native")
            .join(format!("cuda-{cuda_target}"))
            .join("debug")
    );
    let crypto = component("mrml-crypto", &[]);
    assert_ne!(
        rust_metadata_discriminator(&crypto, "WINDOWS", "x86_64-pc-windows-gnullvm", "default"),
        rust_metadata_discriminator(&crypto, "WINDOWS", "x86_64-pc-windows-gnullvm", "core")
    );
    assert!(valid_gpu_architecture("sm_120"));
    assert!(valid_gpu_architecture("compute_90"));
    assert!(!valid_gpu_architecture("sm_120;other"));
    assert!(!valid_gpu_architecture("sm_"));
}

#[test]
fn experimental_linker_bounds_raw_input_operands_after_syntax_checks() {
    for operation in ["link-elf", "link-pe"] {
        let mut args = vec!["mrml-rustc-experimental".to_owned(), operation.to_owned()];
        args.extend((0..256).map(|index| format!("fixture-{index}.o")));
        args.extend(["--entry", "start", "-o", "image"].map(str::to_owned));

        let request = parse_experimental_link_request(&args, operation).unwrap();
        assert_eq!(request.inputs.len(), 256);

        args.insert(2 + 256, "fixture-256.o".into());
        assert_eq!(
            parse_experimental_link_request(&args, operation),
            Err("link input count must be between 1 and 256".into()),
        );

        args[2] = "--bad-input".into();
        assert_eq!(
            parse_experimental_link_request(&args, operation),
            Err("CompilerLinkInputInvalid".into()),
        );

        args[2] = "fixture-0.o".into();
        args.pop();
        assert_eq!(
            parse_experimental_link_request(&args, operation),
            Err("CompilerLinkSyntaxError".into()),
        );
    }
}

#[test]
fn experimental_linker_selection_is_explicit_and_fail_closed() {
    let arguments = [
        "mrml-rustc-experimental",
        "link-elf",
        "entry.o",
        "core.rlib",
        "--entry",
        "start",
        "-o",
        "image",
        "--release",
    ]
    .map(str::to_owned);
    assert_eq!(
        parse_experimental_link_request(&arguments, "link-elf").unwrap(),
        ExperimentalLinkRequest {
            inputs: vec!["entry.o", "core.rlib"],
            entry: "start",
            output: "image",
            release: true,
        }
    );
    assert_eq!(
        parse_experimental_link_request(
            &[
                "mrml-rustc-production".into(),
                "link-elf".into(),
                "entry.o".into(),
                "--entry".into(),
                "start".into(),
                "-o".into(),
                "image".into(),
            ],
            "link-elf"
        ),
        Err("CompilerModeUnavailable { mode: MrmlRustcProduction }".into())
    );
    assert!(
        parse_experimental_link_request(
            &[
                "mrml-rustc-experimental".into(),
                "link-elf".into(),
                "--entry".into(),
                "start".into(),
                "-o".into(),
                "image".into(),
            ],
            "link-elf"
        )
        .is_err()
    );
    let compile_arguments = [
        "mrml-rustc-experimental",
        "compile-elf",
        "source.rs",
        "--function",
        "start",
        "-o",
        "image",
        "--release",
        "--target-os",
        "linux",
    ]
    .map(str::to_owned);
    assert_eq!(
        parse_experimental_compile_request(&compile_arguments, "compile-elf").unwrap(),
        ExperimentalCompileRequest {
            input: "source.rs",
            function: "start",
            output: "image",
            target_os: Some("linux"),
            overflow_checks: None,
            external_enums: Vec::new(),
            external_records: Vec::new(),
            external_constants: Vec::new(),
            release: true,
        }
    );
    assert_eq!(
        parse_experimental_compile_request(
            &[
                "upstream-rustc".into(),
                "compile-elf".into(),
                "source.rs".into(),
                "--function".into(),
                "start".into(),
                "-o".into(),
                "image".into(),
            ],
            "compile-elf"
        ),
        Err("CompilerOperationUnsupported { mode: UpstreamRustc, operation: compile-elf }".into())
    );
    assert!(
        parse_experimental_compile_request(
            &[
                "mrml-rustc-experimental".into(),
                "compile-elf".into(),
                "source.rs".into(),
                "--function".into(),
                "start".into(),
                "-o".into(),
            ],
            "compile-elf"
        )
        .is_err()
    );
    let pe_arguments = [
        "mrml-rustc-experimental",
        "compile-pe",
        "source.rs",
        "--function",
        "start",
        "-o",
        "image.exe",
    ]
    .map(str::to_owned);
    assert_eq!(
        parse_experimental_compile_request(&pe_arguments, "compile-pe").unwrap(),
        ExperimentalCompileRequest {
            input: "source.rs",
            function: "start",
            output: "image.exe",
            target_os: None,
            overflow_checks: None,
            external_enums: Vec::new(),
            external_records: Vec::new(),
            external_constants: Vec::new(),
            release: false,
        }
    );
    for (operation, output) in [
        ("compile-elf-object", "entry.o"),
        ("compile-coff-object", "entry.obj"),
    ] {
        let args = [
            "mrml-rustc-experimental",
            operation,
            "source.rs",
            "--function",
            "start",
            "-o",
            output,
        ]
        .map(str::to_owned);
        assert_eq!(
            parse_experimental_compile_request(&args, operation).unwrap(),
            ExperimentalCompileRequest {
                input: "source.rs",
                function: "start",
                output,
                target_os: None,
                overflow_checks: None,
                external_enums: Vec::new(),
                external_records: Vec::new(),
                external_constants: Vec::new(),
                release: false,
            }
        );
    }
    let mut external = pe_arguments.to_vec();
    external.extend(["--extern-enum".into(), "mrml_rustc=object_format.rs".into()]);
    assert_eq!(
        parse_experimental_compile_request(&external, "compile-pe")
            .unwrap()
            .external_enums,
        ["mrml_rustc=object_format.rs"],
    );
    external.extend(["--extern-record".into(), "mrml_rustc=options.rs".into()]);
    external.extend(["--extern-const".into(), "limits=count.rs".into()]);
    let request = parse_experimental_compile_request(&external, "compile-pe").unwrap();
    assert_eq!(request.external_constants, ["limits=count.rs"]);
    assert_eq!(request.external_enums, ["mrml_rustc=object_format.rs"]);
    assert_eq!(request.external_records, ["mrml_rustc=options.rs"]);
    external.extend(["--extern-record".into(), "mrml_rustc=other.rs".into()]);
    assert_eq!(
        parse_experimental_compile_request(&external, "compile-pe")
            .unwrap()
            .external_records,
        ["mrml_rustc=options.rs", "mrml_rustc=other.rs"],
    );
    let mut duplicate_record = external.clone();
    duplicate_record.extend(["--extern-record".into(), "mrml_rustc=options.rs".into()]);
    assert!(parse_experimental_compile_request(&duplicate_record, "compile-pe").is_err());
    external.extend(["--extern-enum".into(), "mrml_rustc=another.rs".into()]);
    assert_eq!(
        parse_experimental_compile_request(&external, "compile-pe")
            .unwrap()
            .external_enums,
        ["mrml_rustc=object_format.rs", "mrml_rustc=another.rs"],
    );
    external.extend(["--extern-enum".into(), "mrml_rustc=object_format.rs".into()]);
    assert!(parse_experimental_compile_request(&external, "compile-pe").is_err());
    let pe_link_arguments = [
        "mrml-rustc-experimental",
        "link-pe",
        "entry.obj",
        "core.rlib",
        "--entry",
        "start",
        "-o",
        "image.exe",
    ]
    .map(str::to_owned);
    assert_eq!(
        parse_experimental_link_request(&pe_link_arguments, "link-pe").unwrap(),
        ExperimentalLinkRequest {
            inputs: vec!["entry.obj", "core.rlib"],
            entry: "start",
            output: "image.exe",
            release: false,
        }
    );
}
#[test]
fn linux_address_sanitizer_links_the_unwind_runtime() {
    let mut command = Command::new("rustc");
    apply_rust_sanitizer(&mut command, Some("address"), "x86_64-unknown-linux-gnu").unwrap();
    let arguments = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    for library in ["gcc_s", "util", "rt", "pthread", "m", "dl"] {
        let link_argument = format!("link-arg=-l{library}");
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair == ["-C", link_argument.as_str()]),
            "missing Linux ASan runtime dependency {library}"
        );
    }
}
#[test]
fn rust_externs_are_target_scoped_and_unique() {
    let externs =
        parse_rust_externs("mrml-linux=mrml_linux@LINUX?nvidia;mrml-windows=mrml_windows@WINDOWS")
            .unwrap();
    assert_eq!(externs.len(), 2);
    assert_eq!(externs[0].package, "mrml-linux");
    assert_eq!(externs[0].targets, ["LINUX"]);
    assert_eq!(externs[0].feature.as_deref(), Some("nvidia"));
    assert_eq!(externs[0].provider_profile, "default");
    assert_eq!(externs[1].feature, None);
    assert_eq!(externs[1].provider_profile, "default");
    let profiled = parse_rust_externs("mrml-crypto=mrml_crypto@*?core#kernel").unwrap();
    assert_eq!(profiled[0].feature.as_deref(), Some("core"));
    assert_eq!(profiled[0].provider_profile, "kernel");
    let test_only = parse_rust_externs("mrml-crypto=mrml_crypto@*#core!test").unwrap();
    assert!(test_only[0].test_only);
    assert_eq!(test_only[0].provider_profile, "core");
    let mut forwarded = parse_rust_externs("mrml-model=mrml_model@*").unwrap();
    forwarded[0]
        .provider_profiles
        .insert("auto".into(), "auto".into());
    assert_eq!(rust_extern_provider_profile(&forwarded[0], "auto"), "auto");
    assert_eq!(
        rust_extern_provider_profile(&forwarded[0], "runtime"),
        "default"
    );
    assert!(parse_rust_externs("mrml-runtime=bad-name@*").is_err());
    assert!(parse_rust_externs("mrml-runtime=mrml_runtime@*?").is_err());
    assert!(parse_rust_externs("mrml-runtime=mrml_runtime@*#bad-name").is_err());
    assert!(
        parse_rust_externs("mrml-runtime=mrml_runtime@WINDOWS;mrml-runtime=runtime_again@LINUX")
            .is_err()
    );
}
#[test]
fn input_policy_requires_every_unique_kind() {
    let policy = parse_input_policy(
        "build-script:1,proc-macro:0,native-link:2,compile-env:3,included-file:4,external-command:5",
        7,
    )
    .unwrap();
    assert_eq!(policy.build_scripts, 1);
    assert_eq!(policy.external_commands, 5);
    assert!(parse_input_policy("build-script:0", 7).is_err());
    assert!(parse_input_policy(
        "build-script:0,build-script:0,proc-macro:0,native-link:0,compile-env:0,included-file:0,external-command:0",
        7
    )
    .is_err());
}

#[test]
fn native_graph_orders_dependencies_before_consumers() {
    let workspace = workspace(vec![
        component("application", &["service", "library"]),
        component("service", &["library"]),
        component("library", &[]),
    ]);
    let graph = verify_native_graph(&workspace).unwrap();
    let order: Vec<_> = graph
        .order
        .iter()
        .map(|index| workspace.components[*index].cargo_package.as_str())
        .collect();
    assert_eq!(graph.dependency_count, 3);
    assert_eq!(order, ["library", "service", "application"]);
}

#[test]
fn native_graph_rejects_missing_dependencies() {
    let error =
        verify_native_graph(&workspace(vec![component("application", &["missing"])])).unwrap_err();
    assert!(error.contains("MissingDependency"));
    assert!(error.contains("missing"));
}

#[test]
fn native_graph_reports_the_cycle_path() {
    let error = verify_native_graph(&workspace(vec![
        component("alpha", &["beta"]),
        component("beta", &["alpha"]),
    ]))
    .unwrap_err();
    assert_eq!(
        error,
        "DependencyCycle { path: org.mrml.alpha -> org.mrml.beta -> org.mrml.alpha }"
    );
}

#[test]
fn native_graph_rejects_unknown_targets_and_empty_outputs() {
    let mut invalid_target = component("invalid-target", &[]);
    invalid_target.targets = vec!["PLAN9".into()];
    assert!(
        verify_native_graph(&workspace(vec![invalid_target]))
            .unwrap_err()
            .contains("InvalidComponentTarget")
    );

    let mut missing_output = component("missing-output", &[]);
    missing_output.outputs.clear();
    assert!(
        verify_native_graph(&workspace(vec![missing_output]))
            .unwrap_err()
            .contains("MissingComponentOutput")
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_restore_routes_verify_only_and_mutating_forms() {
    let verify = ["--verify-only"].map(str::to_owned);
    assert_eq!(
        cert_restore_command(&verify).unwrap_err(),
        "CertificateBackupPolicyGenerationMissing"
    );
    assert_eq!(
        cert_restore_command(&[]).unwrap_err(),
        "CertificateBackupPolicyGenerationMissing"
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_backup_create_requires_exact_export_inputs() {
    let create = ["create"].map(str::to_owned);
    assert_eq!(
        cert_backup_command(&create).unwrap_err(),
        "CertificateBackupPolicyGenerationMissing"
    );
}

#[test]
#[cfg(not(mrml_stage_zero))]
fn certificate_backup_create_receipt_is_secret_free_and_machine_stable() {
    let receipt = BackupExportReceipt {
        export_generation: 9,
        policy_generation: 4,
        offset: 120,
        total_bytes: 120,
        record_count: 3,
        backup_digest: [0xab; 32],
        finished: true,
    };
    let rendered =
        render_backup_export_receipt(receipt, "backup file.mrcb", OutputMode::Structured);
    assert!(rendered.contains("operation=create|status=PASS"));
    assert!(rendered.contains("file_hex=6261636b75702066696c652e6d726362"));
    assert!(!rendered.contains("backup file"));
}

#[test]
fn native_warning_policy_preserves_program_and_provider_arguments() {
    for deny_warnings in [false, true] {
        let root = RustCompileMode {
            target: "UEFI",
            compile_target: "x86_64-unknown-uefi",
            release: true,
            test: false,
            gpu_arch: None,
            compile_env: &BTreeMap::new(),
            sanitizer: None,
            deny_warnings,
        };
        let provider = root.for_provider();
        for mode in [root, provider, provider.for_provider()] {
            let base = ["--target", "x86_64-unknown-uefi", "--sysroot", "oracle",
                "--crate-type", "lib"];
            let mut command = std::process::Command::new("pinned-oracle-rustc");
            command.args(base);
            apply_warning_policy(&mut command, mode.deny_warnings);
            let mut expected = base.to_vec();
            if deny_warnings {
                expected.extend(["-D", "warnings"]);
            }
            assert_eq!(command.get_program(), "pinned-oracle-rustc");
            assert!(command.get_args().eq(expected.into_iter().map(std::ffi::OsStr::new)));
        }
    }
}

#[test]
fn native_warning_policy_cli_parsing() {
    let ws = workspace(Vec::new());
    let args = |values: &[&str]| values.iter().map(|value| (*value).to_owned()).collect::<Vec<_>>();
    let default = build_or_test(&ws, &args(&["build", "missing", "--target", "uefi-x86_64"]));
    let opt_in = build_or_test(
        &ws, &args(&["build", "missing", "--target", "uefi-x86_64", "--deny-warnings"]),
    );
    assert_eq!(default, Err("NoMatchingComponents { target: UEFI }".into()));
    assert_eq!(opt_in, default);
    assert_eq!(
        build_or_test(&ws, &args(&["test", "missing", "--deny-warnings"])),
        Err("--deny-warnings requires a native build".into()),
    );
}

#[test]
fn experimental_object_preflight_resolves_relative_outputs_from_workspace_root() {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mrml-object-preflight-{}-{suffix}",
        std::process::id(),
    ));
    fs::create_dir(&directory).unwrap();
    let existing = directory.join("existing.obj");
    fs::write(&existing, b"retained object").unwrap();

    assert!(experimental_object_output_exists(
        &directory,
        Path::new("existing.obj"),
    ));
    assert!(!experimental_object_output_exists(
        &directory,
        Path::new("missing.obj"),
    ));

    #[cfg(windows)]
    for output in [r"C:existing.obj", r"\existing.obj"] {
        assert!(!experimental_object_output_exists(
            &directory,
            Path::new(output),
        ));
    }

    assert_eq!(fs::read(&existing).unwrap(), b"retained object");
    fs::remove_file(&existing).unwrap();
    fs::remove_dir(&directory).unwrap();
}

#[test]
fn experimental_object_compile_assembles_complete_driver_arguments() {
    let args = [
        "mrml-rustc-experimental",
        "compile-coff-object",
        "--extern-const",
        "limits=source files/count.rs",
        "source files/input.rs",
        "--target-os",
        "windows",
        "--extern-enum",
        "types=first.rs",
        "--function",
        "increment",
        "--extern-record",
        "types=record.rs",
        "--overflow-checks",
        "no",
        "--extern-enum",
        "types=second.rs",
        "-o",
        "output files/result.obj",
        "--release",
    ]
    .map(str::to_owned);
    let request = parse_experimental_compile_request(&args, "compile-coff-object").unwrap();
    assert!(request.release);
    assert_eq!(
        request.driver_emit_arguments("coff"),
        [
            "--emit",
            "coff",
            "--function",
            "increment",
            "-C",
            "overflow-checks=no",
            "source files/input.rs",
            "-o",
            "output files/result.obj",
            "--extern-enum",
            "types=first.rs",
            "--extern-enum",
            "types=second.rs",
            "--extern-record",
            "types=record.rs",
            "--extern-const",
            "limits=source files/count.rs",
            "--target-os",
            "windows",
        ]
        .map(str::to_owned)
        .to_vec(),
    );
}

#[test]
fn experimental_object_compile_forwards_only_explicit_overflow_policy() {
    for (operation, emit) in [("compile-coff-object", "coff"), ("compile-elf-object", "elf64")] {
        let base = [
            "mrml-rustc-experimental", operation, "source.rs",
            "--function", "increment", "-o", "output.o", "--release",
        ]
        .map(str::to_owned);
        let default = parse_experimental_compile_request(&base, operation).unwrap();
        assert_eq!(default.overflow_checks, None);
        assert_eq!(
            default.driver_emit_arguments(emit),
            ["--emit", emit, "--function", "increment", "source.rs", "-o", "output.o"]
                .map(str::to_owned)
                .to_vec(),
        );

        for (value, driver_value) in [
            ("yes", "overflow-checks=yes"),
            ("no", "overflow-checks=no"),
        ] {
            let mut args = base.to_vec();
            args.extend(["--overflow-checks", value].map(str::to_owned));
            let request = parse_experimental_compile_request(&args, operation).unwrap();
            assert!(request.release);
            assert_eq!(
                request.driver_emit_arguments(emit),
                [
                    "--emit", emit, "--function", "increment", "-C", driver_value,
                    "source.rs", "-o", "output.o",
                ]
                .map(str::to_owned)
                .to_vec(),
            );
        }

        for (suffix, expected) in [
            (&["--overflow-checks"][..], "MissingOptionValue { option: --overflow-checks }"),
            (&["--overflow-checks", "maybe"][..], "expected --overflow-checks yes or no"),
            (
                &["--overflow-checks", "yes", "--overflow-checks", "no"][..],
                "InvalidOption { option: --overflow-checks }",
            ),
        ] {
            let mut args = base.to_vec();
            args.extend(suffix.iter().map(|value| (*value).to_owned()));
            assert_eq!(
                parse_experimental_compile_request(&args, operation),
                Err(expected.into()),
            );
        }

        for executable_operation in ["compile-pe", "compile-elf"] {
            let mut args = base.to_vec();
            args[1] = executable_operation.to_owned();
            args.extend(["--overflow-checks", "no"].map(str::to_owned));
            assert_eq!(
                parse_experimental_compile_request(&args, executable_operation),
                Err("InvalidOption { option: --overflow-checks }".into()),
            );
        }
    }
}
