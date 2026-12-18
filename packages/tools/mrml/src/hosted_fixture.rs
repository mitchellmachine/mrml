use super::{
    Component, RustCompileMode, Workspace, apply_rust_compile_target, apply_rust_features,
    compile_rust_component, default_rust_target, ensure_artifact_directory, find_component,
    host_family, native_output_dir, pinned_tool, rust_extern_active, rust_extern_provider_profile,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

const NETWORK_CASE: &str = "tests::mixed_images::network_owning_fixture::network_host_copy_refusal_returns_original_config_charge";
const PAIR_CASE: &str = "tests::mixed_images::network_owning_fixture::slot_zero_pair_second_allocation_refusal_scrubs_first_copy";

pub(super) fn run(workspace: &Workspace, args: &[String]) -> Result<(), String> {
    let (fixture, case) = match args {
        [flag, name] if flag == "--fixture" && name == "hosted-network-refusal" => {
            ("hosted-network-refusal", NETWORK_CASE)
        }
        [flag, name] if flag == "--fixture" && name == "hosted-slot-zero-pair-refusal" => {
            ("hosted-slot-zero-pair-refusal", PAIR_CASE)
        }
        _ => return Err(
            "FixtureUsageError { expected: mrml test --fixture <hosted-network-refusal|hosted-slot-zero-pair-refusal> }".into(),
        ),
    };
    if host_family()? != "LINUX" {
        return Err("HostedNetworkRefusalFixtureRequiresLinux".into());
    }

    let target = "LINUX";
    let compile_target = default_rust_target(target)?;
    let mode = RustCompileMode {
        target,
        compile_target,
        release: true,
        test: false,
        gpu_arch: None,
        compile_env: &BTreeMap::new(),
        sanitizer: None,
        deny_warnings: false,
    };
    let output_dir = native_output_dir(workspace, target, compile_target, mode.release)?
        .join(fixture);
    ensure_artifact_directory(&output_dir)?;

    let mut built = BTreeMap::new();
    let backend = find_component(workspace, "mrml-kvm")?;
    let library = output_dir.join("libmrml_kvm.rlib");
    compile_fixture(workspace, backend, &mode, &mut built, &[], &library)?;

    let config = find_component(workspace, "mrml-config")?;
    let harness = output_dir.join("mrml_config_host_copy_tests");
    compile_fixture(
        workspace,
        config,
        &RustCompileMode { test: true, ..mode },
        &mut built,
        &[format!("mrml_kvm={}", library.display())],
        &harness,
    )?;

    let listed = Command::new(&harness)
        .args(["--list", "--exact", case])
        .output()
        .map_err(|error| error.to_string())?;
    let expected = format!("{case}: test");
    if !listed.status.success()
        || !String::from_utf8_lossy(&listed.stdout)
            .lines()
            .any(|line| line == expected)
    {
        return Err("HostedNetworkRefusalFixtureCaseMissing".into());
    }
    let status = Command::new(harness)
        .args(["--exact", case])
        .status()
        .map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!(
            "HostedNetworkRefusalFixtureFailed {{ status: {status} }}"
        ));
    }
    Ok(())
}

fn compile_fixture(
    workspace: &Workspace,
    component: &Component,
    mode: &RustCompileMode<'_>,
    built: &mut BTreeMap<String, Option<PathBuf>>,
    fixture_externs: &[String],
    output: &Path,
) -> Result<(), String> {
    let action = component
        .rust_action
        .as_ref()
        .ok_or("NativeActionDisappeared")?;
    let mut externs = Vec::new();
    for dependency in action.externs.iter().filter(|dependency| {
        rust_extern_active(
            dependency,
            action,
            mode.target,
            mode.compile_target,
            "default",
            mode.test,
        )
    }) {
        let provider = find_component(workspace, &dependency.package)?;
        let artifact = compile_rust_component(
            workspace,
            provider,
            &RustCompileMode {
                test: false,
                ..*mode
            },
            rust_extern_provider_profile(dependency, "default"),
            None,
            built,
        )?;
        externs.push(artifact.extern_argument(&dependency.crate_name)?);
    }
    let deps = native_output_dir(workspace, mode.target, mode.compile_target, mode.release)?;
    let mut rustc = Command::new(pinned_tool("rustc")?);
    rustc
        .current_dir(&workspace.root)
        .args(["--edition", "2024", "-Cpanic=abort", "-Dwarnings"])
        .args(["--cfg", "feature=\"hosted-network-refusal-fixture\""])
        .arg("-L")
        .arg(format!("dependency={}", deps.display()))
        .arg(&action.source)
        .arg("-o")
        .arg(output);
    if mode.test {
        rustc.args([
            "--crate-name",
            "mrml_config_host_copy_tests",
            "--test",
            "-Zpanic-abort-tests",
        ]);
    } else {
        rustc.args(["--crate-name", &action.crate_name, "--crate-type", "rlib"]);
    }
    apply_rust_features(&mut rustc, component, action, mode.target, "default");
    apply_rust_compile_target(&mut rustc, mode.compile_target)?;
    for argument in externs.iter().chain(fixture_externs) {
        rustc.arg("--extern").arg(argument);
    }
    let status = rustc.status().map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!(
            "HostedNetworkRefusalFixtureCompileFailed {{ component: {}, status: {status} }}",
            component.id
        ));
    }
    Ok(())
}
