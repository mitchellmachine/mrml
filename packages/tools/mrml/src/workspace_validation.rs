use crate::Component;

pub(super) fn validate(components: &[Component]) -> Result<(), String> {
    for component in components {
        if let Some(action) = &component.rust_action {
            if action
                .compile_env
                .iter()
                .map(|input| input.uses)
                .sum::<usize>()
                + action.absent_compile_env.len()
                + usize::from(action.ptx.is_some())
                != component.input_policy.compile_env
            {
                return Err(format!(
                    "RustCompileEnvDrift {{ component: {}, declared: {}, inputs: {} }}",
                    component.id,
                    action
                        .compile_env
                        .iter()
                        .map(|input| input.uses)
                        .sum::<usize>()
                        + action.absent_compile_env.len()
                        + usize::from(action.ptx.is_some()),
                    component.input_policy.compile_env
                ));
            }
            if !component.features.is_empty() {
                let mut covered: Vec<_> = action
                    .feature_sets
                    .iter()
                    .flat_map(|set| set.targets.iter().cloned())
                    .collect();
                let mut required = component.targets.clone();
                covered.sort();
                required.sort();
                if covered != required {
                    return Err(format!(
                        "RustFeatureSetMissing {{ component: {}, targets: {} }}",
                        component.id,
                        required.join(",")
                    ));
                }
            }
            let mut declared_libraries: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":lib"))
                .collect();
            let mut library_actions = if action.crate_type == "lib" {
                vec![action.crate_name.as_str()]
            } else {
                Vec::new()
            };
            declared_libraries.sort();
            library_actions.sort();
            if declared_libraries != library_actions {
                return Err(format!(
                    "RustLibraryOutputDrift {{ component: {}, outputs: {}, libraries: {} }}",
                    component.id,
                    declared_libraries.join(","),
                    library_actions.join(",")
                ));
            }
            let mut declared_cdylibs: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":cdylib"))
                .collect();
            let mut cdylib_actions = if action.crate_type == "cdylib" {
                vec![action.crate_name.as_str()]
            } else {
                Vec::new()
            };
            declared_cdylibs.sort();
            cdylib_actions.sort();
            if declared_cdylibs != cdylib_actions {
                return Err(format!(
                    "RustCdylibOutputDrift {{ component: {}, outputs: {}, cdylibs: {} }}",
                    component.id,
                    declared_cdylibs.join(","),
                    cdylib_actions.join(",")
                ));
            }
            for external in &action.externs {
                let dependency = components
                    .iter()
                    .find(|candidate| candidate.cargo_package == external.package)
                    .and_then(|candidate| candidate.rust_action.as_ref())
                    .ok_or_else(|| {
                        format!(
                            "NativeDependencyActionMissing {{ component: {}, dependency: {} }}",
                            component.id, external.package
                        )
                    })?;
                if dependency.crate_type != "lib" {
                    return Err(format!(
                        "NativeDependencyNotLibrary {{ component: {}, dependency: {} }}",
                        component.id, external.package
                    ));
                }
                if external.provider_profile != "default" {
                    for target in component
                        .targets
                        .iter()
                        .chain(action.host_build_targets.iter())
                        .chain(action.projected_build_targets.iter())
                        .chain(action.host_test_targets.iter())
                        .filter(|target| external.targets.contains(target))
                    {
                        if !dependency.feature_profiles.iter().any(|profile| {
                            profile.name == external.provider_profile
                                && profile.targets.contains(target)
                        }) {
                            return Err(format!(
                                "RustExternProviderProfileMissing {{ component: {}, dependency: {}, profile: {}, target: {} }}",
                                component.id, external.package, external.provider_profile, target
                            ));
                        }
                    }
                }
            }
            let mut declared: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":test"))
                .collect();
            let mut actions: Vec<_> = action.tests.iter().map(|test| test.name.as_str()).collect();
            declared.sort();
            actions.sort();
            if declared != actions {
                return Err(format!(
                    "RustTestOutputDrift {{ component: {}, outputs: {}, tests: {} }}",
                    component.id,
                    declared.join(","),
                    actions.join(",")
                ));
            }
            let mut declared_examples: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":example"))
                .collect();
            let mut example_actions: Vec<_> = action
                .examples
                .iter()
                .map(|example| example.name.as_str())
                .collect();
            declared_examples.sort();
            example_actions.sort();
            if declared_examples != example_actions {
                return Err(format!(
                    "RustExampleOutputDrift {{ component: {}, outputs: {}, examples: {} }}",
                    component.id,
                    declared_examples.join(","),
                    example_actions.join(",")
                ));
            }
            let mut declared_benchmarks: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":bench"))
                .collect();
            let mut benchmark_actions: Vec<_> = action
                .benchmarks
                .iter()
                .map(|benchmark| benchmark.name.as_str())
                .collect();
            declared_benchmarks.sort();
            benchmark_actions.sort();
            if declared_benchmarks != benchmark_actions {
                return Err(format!(
                    "RustBenchmarkOutputDrift {{ component: {}, outputs: {}, benchmarks: {} }}",
                    component.id,
                    declared_benchmarks.join(","),
                    benchmark_actions.join(",")
                ));
            }
            let mut declared_generated: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":generated"))
                .collect();
            let mut ptx_actions = action
                .ptx
                .iter()
                .map(|ptx| ptx.output.as_str())
                .collect::<Vec<_>>();
            declared_generated.sort();
            ptx_actions.sort();
            if declared_generated != ptx_actions
                || action.ptx.is_some()
                    && (component.input_policy.build_scripts != 0
                        || component.input_policy.external_commands != 0
                        || component.input_policy.included_files != 1)
            {
                return Err(format!(
                    "RustGeneratedOutputDrift {{ component: {} }}",
                    component.id
                ));
            }
            let mut declared_binaries: Vec<_> = component
                .outputs
                .iter()
                .filter_map(|output| output.strip_suffix(":bin"))
                .collect();
            let mut binary_actions: Vec<_> = action
                .binaries
                .iter()
                .map(|binary| binary.output.as_str())
                .collect();
            declared_binaries.sort();
            binary_actions.sort();
            if declared_binaries != binary_actions {
                return Err(format!(
                    "RustBinaryOutputDrift {{ component: {}, outputs: {}, binaries: {} }}",
                    component.id,
                    declared_binaries.join(","),
                    binary_actions.join(",")
                ));
            }
        }
    }
    if let Some(component) = components
        .iter()
        .find(|component| component.rust_action.is_none())
    {
        return Err(format!(
            "NativeActionMissing {{ component: {} }}",
            component.id
        ));
    }
    Ok(())
}
