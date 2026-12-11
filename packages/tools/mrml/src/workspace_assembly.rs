use crate::workspace_manifest::ManifestDeclarations;
use crate::{
    Component, MAX_COMPONENTS, RustAction, RustBenchmark, RustBinary, RustCompileEnv, RustExample,
    RustPtx, RustTest, Workspace, mrml_package_identifier, parse_input_policy, parse_rust_externs,
    rust_identifier, rust_output_name, safe_relative_path, split_declaration,
    valid_gpu_architecture, workspace_profiles, workspace_validation,
};
use std::path::PathBuf;

pub(super) fn assemble(
    root: PathBuf,
    declarations: ManifestDeclarations,
) -> Result<Workspace, String> {
    let mut components = Vec::new();
    let mut rust_actions = Vec::new();
    let mut rust_tests = Vec::new();
    let mut rust_test_policies = Vec::new();
    let mut rust_host_builds = Vec::new();
    let mut rust_projected_builds = Vec::new();
    let mut rust_host_tests = Vec::new();
    let mut rust_examples = Vec::new();
    let mut rust_benchmarks = Vec::new();
    let mut rust_binaries = Vec::new();
    let mut rust_ptx = Vec::new();
    let mut rust_compile_env = Vec::new();
    let mut rust_absent_compile_env = Vec::new();
    let mut profiles = workspace_profiles::BuildProfiles::default();
    for (index, record) in declarations.records.iter().enumerate() {
        let fields: Vec<&str> = record.iter().map(String::as_str).collect();
        match fields.as_slice() {
            [
                "component",
                id,
                path,
                cargo,
                class,
                targets,
                default,
                dependencies,
                features,
                outputs,
                input_policy,
            ] => {
                if components.len() >= MAX_COMPONENTS {
                    return Err(format!("ComponentCountLimit {{ limit: {MAX_COMPONENTS} }}"));
                }
                if !mrml_package_identifier(id) {
                    return Err(format!(
                        "InvalidPackageIdentity {{ line: {}, package: {id} }}",
                        index + 1
                    ));
                }
                if components.iter().any(|item: &Component| {
                    item.id == *id || item.path == *path || item.cargo_package == *cargo
                }) {
                    return Err(format!(
                        "DuplicateComponent {{ line: {}, id: {id} }}",
                        index + 1
                    ));
                }
                if !safe_relative_path(path) || !root.join(path).join("mrml.toml").is_file() {
                    return Err(format!(
                        "ComponentPathMissing {{ line: {}, path: {path} }}",
                        index + 1
                    ));
                }
                components.push(Component {
                    id: (*id).into(),
                    path: (*path).into(),
                    cargo_package: (*cargo).into(),
                    class: (*class).into(),
                    targets: targets.split(',').map(str::to_owned).collect(),
                    default: *default == "true",
                    dependencies: split_declaration(dependencies),
                    features: split_declaration(features),
                    outputs: split_declaration(outputs),
                    input_policy: parse_input_policy(input_policy, index + 1)?,
                    input_sites: declarations
                        .build_inputs
                        .get(*id)
                        .cloned()
                        .ok_or_else(|| format!("BuildInputPolicyMissing {{ package: {id} }}"))?,
                    isolation: declarations
                        .isolation_policies
                        .get(*id)
                        .cloned()
                        .ok_or_else(|| format!("IsolationPolicyMissing {{ package: {id} }}"))?,
                    rust_action: None,
                });
            }
            ["action", component, crate_name, crate_type, source, externs] => {
                if rust_actions.iter().any(
                    |(existing, _, _, _, _): &(String, String, String, String, String)| {
                        existing == component
                    },
                ) {
                    return Err(format!(
                        "DuplicateRustAction {{ line: {}, component: {component} }}",
                        index + 1
                    ));
                }
                rust_actions.push((
                    (*component).into(),
                    (*crate_name).into(),
                    (*crate_type).into(),
                    (*source).into(),
                    (*externs).into(),
                ));
            }
            ["test", component, name, source, self_extern] => {
                rust_tests.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*source).to_owned(),
                    (*self_extern).to_owned(),
                ));
            }
            ["test-policy", component, stack_bytes] => {
                rust_test_policies.push(((*component).to_owned(), (*stack_bytes).to_owned()));
            }
            ["host-builds", component, targets] => {
                rust_host_builds.push(((*component).to_owned(), (*targets).to_owned()));
            }
            ["projected-builds", component, targets] => {
                rust_projected_builds.push(((*component).to_owned(), (*targets).to_owned()));
            }
            ["host-tests", component, targets] => {
                rust_host_tests.push(((*component).to_owned(), (*targets).to_owned()));
            }
            ["example", component, name, source] => {
                rust_examples.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*source).to_owned(),
                    "*".to_owned(),
                    String::new(),
                ));
            }
            ["example", component, name, source, targets, feature] => {
                rust_examples.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*source).to_owned(),
                    (*targets).to_owned(),
                    (*feature).to_owned(),
                ));
            }
            ["benchmark", component, name, source, self_extern] => {
                rust_benchmarks.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*source).to_owned(),
                    (*self_extern).to_owned(),
                ));
            }
            [
                "ptx",
                component,
                output,
                source,
                feature,
                compile_env,
                default_gpu_arch,
            ] => {
                rust_ptx.push((
                    (*component).to_owned(),
                    (*output).to_owned(),
                    (*source).to_owned(),
                    (*feature).to_owned(),
                    (*compile_env).to_owned(),
                    (*default_gpu_arch).to_owned(),
                ));
            }
            ["binary", component, output, crate_name, source, self_extern] => {
                rust_binaries.push((
                    (*component).to_owned(),
                    (*output).to_owned(),
                    (*crate_name).to_owned(),
                    (*source).to_owned(),
                    (*self_extern).to_owned(),
                    "*".to_owned(),
                    String::new(),
                ));
            }
            [
                "binary",
                component,
                output,
                crate_name,
                source,
                self_extern,
                targets,
                feature,
            ] => {
                rust_binaries.push((
                    (*component).to_owned(),
                    (*output).to_owned(),
                    (*crate_name).to_owned(),
                    (*source).to_owned(),
                    (*self_extern).to_owned(),
                    (*targets).to_owned(),
                    (*feature).to_owned(),
                ));
            }
            ["compile-env", component, name, value] => {
                rust_compile_env.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*value).to_owned(),
                    "1".to_owned(),
                ));
            }
            ["compile-env", component, name, value, uses] => {
                rust_compile_env.push((
                    (*component).to_owned(),
                    (*name).to_owned(),
                    (*value).to_owned(),
                    (*uses).to_owned(),
                ));
            }
            ["compile-env-absent", component, name] => {
                rust_absent_compile_env.push(((*component).to_owned(), (*name).to_owned()));
            }
            _ if profiles.record(fields.as_slice()) => {}
            _ => return Err(format!("WorkspaceSyntaxError {{ line: {} }}", index + 1)),
        }
    }
    if components.is_empty() {
        return Err("EmptyWorkspace".into());
    }
    for (component_id, crate_name, crate_type, source, externs) in rust_actions {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| format!("RustActionComponentMissing {{ component: {component_id} }}"))?;
        if !matches!(crate_type.as_str(), "lib" | "cdylib" | "none") {
            return Err(format!(
                "UnsupportedRustActionType {{ component: {component_id}, crate_type: {crate_type} }}"
            ));
        }
        if !rust_identifier(&crate_name) {
            return Err(format!(
                "RustActionCrateNameInvalid {{ component: {component_id}, crate_name: {crate_name} }}"
            ));
        }
        let externs = parse_rust_externs(&externs)?;
        if externs.iter().any(|external| {
            external
                .feature
                .as_ref()
                .is_some_and(|feature| !component.features.iter().any(|known| known == feature))
        }) {
            return Err(format!(
                "RustExternFeatureDrift {{ component: {component_id} }}"
            ));
        }
        let mut extern_packages: Vec<_> = externs
            .iter()
            .map(|external| external.package.clone())
            .collect();
        extern_packages.sort();
        if component.dependencies != extern_packages {
            return Err(format!(
                "RustActionExternDrift {{ component: {component_id}, dependencies: {}, externs: {} }}",
                component.dependencies.join(","),
                extern_packages.join(",")
            ));
        }
        let source_valid = if crate_type == "none" {
            source == "-"
        } else {
            let component_root = root.join(&component.path);
            let source_path = root.join(&source);
            safe_relative_path(&source)
                && source_path.is_file()
                && source_path.starts_with(&component_root)
        };
        if !source_valid {
            return Err(format!(
                "RustActionSourceInvalid {{ component: {component_id}, source: {source} }}"
            ));
        }
        component.rust_action = Some(RustAction {
            crate_name,
            crate_type,
            source,
            externs,
            tests: Vec::new(),
            test_stack_bytes: None,
            host_build_targets: Vec::new(),
            projected_build_targets: Vec::new(),
            host_test_targets: Vec::new(),
            examples: Vec::new(),
            benchmarks: Vec::new(),
            binaries: Vec::new(),
            ptx: None,
            compile_env: Vec::new(),
            absent_compile_env: Vec::new(),
            feature_sets: Vec::new(),
            feature_profiles: Vec::new(),
            target_triples: Vec::new(),
        });
    }
    profiles.apply(&mut components)?;
    for (component_id, stack_bytes) in rust_test_policies {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustTestPolicyComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component.rust_action.as_mut().ok_or_else(|| {
            format!("RustTestPolicyActionMissing {{ component: {component_id} }}")
        })?;
        let bytes = stack_bytes
            .parse::<usize>()
            .map_err(|_| format!("RustTestStackInvalid {{ component: {component_id} }}"))?;
        if !(1024 * 1024..=64 * 1024 * 1024).contains(&bytes)
            || action.test_stack_bytes.replace(bytes).is_some()
        {
            return Err(format!(
                "RustTestStackInvalid {{ component: {component_id}, bytes: {bytes} }}"
            ));
        }
    }
    for (component_id, targets) in rust_host_builds {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustHostBuildComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustHostBuildActionMissing {{ component: {component_id} }}"))?;
        let targets = split_declaration(&targets);
        if targets.is_empty()
            || targets
                .iter()
                .any(|target| !matches!(target.as_str(), "WINDOWS" | "LINUX"))
            || !action.host_build_targets.is_empty()
        {
            return Err(format!(
                "RustHostBuildTargetInvalid {{ component: {component_id}, targets: {} }}",
                targets.join(",")
            ));
        }
        action.host_build_targets = targets;
    }
    for (component_id, targets) in rust_projected_builds {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustProjectedBuildComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component.rust_action.as_mut().ok_or_else(|| {
            format!("RustProjectedBuildActionMissing {{ component: {component_id} }}")
        })?;
        let targets = split_declaration(&targets);
        if targets.is_empty()
            || targets
                .iter()
                .any(|target| !matches!(target.as_str(), "MRML_NATIVE" | "UEFI" | "CUDA"))
            || targets
                .iter()
                .any(|target| component.targets.contains(target))
            || targets
                .iter()
                .any(|target| action.host_build_targets.contains(target))
            || !action.projected_build_targets.is_empty()
        {
            return Err(format!(
                "RustProjectedBuildTargetInvalid {{ component: {component_id}, targets: {} }}",
                targets.join(",")
            ));
        }
        action.projected_build_targets = targets;
    }
    for (component_id, targets) in rust_host_tests {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustHostTestComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustHostTestActionMissing {{ component: {component_id} }}"))?;
        let targets = split_declaration(&targets);
        if targets.is_empty()
            || targets
                .iter()
                .any(|target| !matches!(target.as_str(), "WINDOWS" | "LINUX"))
            || !action.host_test_targets.is_empty()
        {
            return Err(format!(
                "RustHostTestTargetInvalid {{ component: {component_id}, targets: {} }}",
                targets.join(",")
            ));
        }
        action.host_test_targets = targets;
    }
    for (component_id, name, source, self_extern) in rust_tests {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| format!("RustTestComponentMissing {{ component: {component_id} }}"))?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustTestActionMissing {{ component: {component_id} }}"))?;
        if !rust_identifier(&name)
            || !safe_relative_path(&source)
            || !root.join(&source).is_file()
            || !root.join(&source).starts_with(root.join(&component.path))
            || !matches!(self_extern.as_str(), "true" | "false")
            || action.tests.iter().any(|test| test.name == name)
        {
            return Err(format!(
                "RustTestDeclarationInvalid {{ component: {component_id}, test: {name} }}"
            ));
        }
        action.tests.push(RustTest {
            name,
            source,
            self_extern: self_extern == "true",
        });
    }
    for (component_id, name, source, targets, feature) in rust_examples {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustExampleComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustExampleActionMissing {{ component: {component_id} }}"))?;
        let targets = if targets == "*" {
            component.targets.clone()
        } else {
            split_declaration(&targets)
        };
        let feature = (!feature.is_empty()).then_some(feature);
        if !rust_identifier(&name)
            || !safe_relative_path(&source)
            || !root.join(&source).is_file()
            || !root.join(&source).starts_with(root.join(&component.path))
            || targets.is_empty()
            || targets
                .iter()
                .any(|target| !component.targets.contains(target))
            || feature
                .as_ref()
                .is_some_and(|feature| !component.features.contains(feature))
            || action.examples.iter().any(|example| example.name == name)
        {
            return Err(format!(
                "RustExampleDeclarationInvalid {{ component: {component_id}, example: {name} }}"
            ));
        }
        action.examples.push(RustExample {
            name,
            source,
            targets,
            feature,
        });
    }
    for (component_id, name, source, self_extern) in rust_benchmarks {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustBenchmarkComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustBenchmarkActionMissing {{ component: {component_id} }}"))?;
        if !rust_identifier(&name)
            || !safe_relative_path(&source)
            || !root.join(&source).is_file()
            || !root.join(&source).starts_with(root.join(&component.path))
            || !matches!(self_extern.as_str(), "true" | "false")
            || action
                .benchmarks
                .iter()
                .any(|benchmark| benchmark.name == name)
        {
            return Err(format!(
                "RustBenchmarkDeclarationInvalid {{ component: {component_id}, benchmark: {name} }}"
            ));
        }
        action.benchmarks.push(RustBenchmark {
            name,
            source,
            self_extern: self_extern == "true",
        });
    }
    for (component_id, output, source, feature, compile_env, default_gpu_arch) in rust_ptx {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| format!("RustPtxComponentMissing {{ component: {component_id} }}"))?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustPtxActionMissing {{ component: {component_id} }}"))?;
        if !rust_output_name(&output)
            || !output.ends_with(".ptx")
            || !safe_relative_path(&source)
            || !root.join(&source).is_file()
            || !root.join(&source).starts_with(root.join(&component.path))
            || !component.features.contains(&feature)
            || compile_env != "OUT_DIR"
            || !valid_gpu_architecture(&default_gpu_arch)
            || action.ptx.is_some()
        {
            return Err(format!(
                "RustPtxDeclarationInvalid {{ component: {component_id}, output: {output} }}"
            ));
        }
        action.ptx = Some(RustPtx {
            output,
            source,
            feature,
            compile_env,
            default_gpu_arch,
        });
    }
    for (component_id, output, crate_name, source, self_extern, targets, feature) in rust_binaries {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| format!("RustBinaryComponentMissing {{ component: {component_id} }}"))?;
        let action = component
            .rust_action
            .as_mut()
            .ok_or_else(|| format!("RustBinaryActionMissing {{ component: {component_id} }}"))?;
        let targets = if targets == "*" {
            component.targets.clone()
        } else {
            split_declaration(&targets)
        };
        let feature = (!feature.is_empty()).then_some(feature);
        if !rust_output_name(&output)
            || !rust_identifier(&crate_name)
            || !safe_relative_path(&source)
            || !root.join(&source).is_file()
            || !root.join(&source).starts_with(root.join(&component.path))
            || !matches!(self_extern.as_str(), "true" | "false")
            || targets.is_empty()
            || targets
                .iter()
                .any(|target| !component.targets.contains(target))
            || feature
                .as_ref()
                .is_some_and(|feature| !component.features.contains(feature))
            || action.binaries.iter().any(|binary| binary.output == output)
        {
            return Err(format!(
                "RustBinaryDeclarationInvalid {{ component: {component_id}, output: {output} }}"
            ));
        }
        action.binaries.push(RustBinary {
            output,
            crate_name,
            source,
            self_extern: self_extern == "true",
            targets,
            feature,
        });
    }
    for (component_id, name, value, uses) in rust_compile_env {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustCompileEnvComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component.rust_action.as_mut().ok_or_else(|| {
            format!("RustCompileEnvActionMissing {{ component: {component_id} }}")
        })?;
        let uses = uses.parse::<usize>().map_err(|_| {
            format!("RustCompileEnvUseCountInvalid {{ component: {component_id}, name: {name} }}")
        })?;
        if !rust_identifier(&name)
            || value.len() > 1024
            || value.contains(['\r', '\n', '\0'])
            || !(1..=64).contains(&uses)
            || action
                .compile_env
                .iter()
                .any(|existing| existing.name == name)
        {
            return Err(format!(
                "RustCompileEnvInvalid {{ component: {component_id}, name: {name} }}"
            ));
        }
        action
            .compile_env
            .push(RustCompileEnv { name, value, uses });
    }
    for (component_id, name) in rust_absent_compile_env {
        let component = components
            .iter_mut()
            .find(|component| component.id == component_id)
            .ok_or_else(|| {
                format!("RustCompileEnvComponentMissing {{ component: {component_id} }}")
            })?;
        let action = component.rust_action.as_mut().ok_or_else(|| {
            format!("RustCompileEnvActionMissing {{ component: {component_id} }}")
        })?;
        if !rust_identifier(&name)
            || action
                .compile_env
                .iter()
                .any(|existing| existing.name == name)
            || action.absent_compile_env.contains(&name)
        {
            return Err(format!(
                "RustCompileEnvInvalid {{ component: {component_id}, name: {name} }}"
            ));
        }
        action.absent_compile_env.push(name);
    }
    workspace_validation::validate(&components)?;
    Ok(Workspace {
        root,
        components,
        interface_bindings: declarations.interface_bindings,
    })
}
