use crate::{Component, Workspace};

pub(super) fn render(workspace: &Workspace) -> Result<String, String> {
    let mut components = workspace.components.iter().collect::<Vec<_>>();
    components.sort_by(|left, right| left.id.cmp(&right.id));
    let mut encoded = String::from(
        "[lock]\nformat = \"mrml-workspace-lock\"\nversion = 2\ntoolchain = \"nightly-2026-11-26\"\n\n",
    );
    let compile_edges = workspace
        .components
        .iter()
        .map(|component| component.dependencies.len())
        .sum::<usize>();
    const SYSTEM_RELEASE: [(&str, &str); 3] = [
        ("bootloader", "org.mrml.library.uefi"),
        ("kernel", "org.mrml.system.kernel"),
        ("configuration", "org.mrml.service.config"),
    ];
    for (_, package) in SYSTEM_RELEASE {
        if !workspace
            .components
            .iter()
            .any(|candidate| candidate.id == package)
        {
            return Err(format!(
                "SystemReleasePackageMissing {{ package: {package} }}"
            ));
        }
    }
    encoded.push_str("[graphs]\n");
    encoded.push_str(&format!("compile_edges = {compile_edges}\n"));
    encoded.push_str("build_tool_edges = 0\n");
    encoded.push_str(&format!(
        "runtime_interface_edges = {}\n",
        workspace.interface_bindings.len()
    ));
    let package_edges = workspace
        .components
        .iter()
        .map(|component| {
            classified_package_dependencies(workspace, component).map(|edges| edges.len())
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .sum::<usize>();
    encoded.push_str(&format!("package_edges = {package_edges}\n"));
    encoded.push_str(&format!(
        "system_release_edges = {}\n\n",
        SYSTEM_RELEASE.len()
    ));
    for component in components {
        let mut dependencies = component
            .dependencies
            .iter()
            .map(|name| {
                workspace
                    .components
                    .iter()
                    .find(|candidate| &candidate.cargo_package == name)
                    .map(|candidate| candidate.id.as_str())
                    .ok_or_else(|| {
                        format!(
                            "WorkspaceLockDependencyMissing {{ component: {}, dependency: {name} }}",
                            component.id
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        dependencies.sort_unstable();
        encoded.push_str("[[package]]\n");
        encoded.push_str(&format!("id = \"{}\"\n", component.id));
        encoded.push_str(&format!("path = \"{}\"\n", component.path));
        encoded.push_str(&format!(
            "isolation_default = \"{}\"\n",
            component.isolation.preferred().token()
        ));
        encoded.push_str(&format!(
            "isolation_minimum = \"{}\"\n",
            component.isolation.minimum().token()
        ));
        encoded.push_str(&format!(
            "isolation_maximum = \"{}\"\n",
            component.isolation.maximum().token()
        ));
        encoded.push_str("isolation_supported = [");
        for (index, placement) in component.isolation.supported().iter().enumerate() {
            if index != 0 {
                encoded.push_str(", ");
            }
            encoded.push('"');
            encoded.push_str(placement.token());
            encoded.push('"');
        }
        encoded.push_str("]\n");
        encoded.push_str("compile_dependencies = [");
        for (index, dependency) in dependencies.iter().enumerate() {
            if index != 0 {
                encoded.push_str(", ");
            }
            encoded.push('"');
            encoded.push_str(dependency);
            encoded.push('"');
        }
        encoded.push_str("]\n\n");
        let classified = classified_package_dependencies(workspace, component)?;
        for class in ["STATIC_RUNTIME", "BOOT_BOUND", "SYSTEM_RELEASE_BOUND"] {
            encoded.push_str(&format!("{} = [", class.to_ascii_lowercase()));
            let matches = classified
                .iter()
                .filter(|(_, edge_class)| edge_class == &class)
                .map(|(package, _)| package.as_str())
                .collect::<Vec<_>>();
            for (index, package) in matches.iter().enumerate() {
                if index != 0 {
                    encoded.push_str(", ");
                }
                encoded.push('"');
                encoded.push_str(package);
                encoded.push('"');
            }
            encoded.push_str("]\n");
        }
        encoded.push('\n');
    }
    for binding in &workspace.interface_bindings {
        encoded.push_str("[[interface_binding]]\n");
        encoded.push_str(&format!("consumer = \"{}\"\n", binding.consumer));
        encoded.push_str(&format!("interface = \"{}\"\n", binding.interface));
        encoded.push_str(&format!("generation = {}\n", binding.generation));
        encoded.push_str(&format!("fingerprint = \"{}\"\n", binding.fingerprint));
        encoded.push_str(&format!("provider = \"{}\"\n", binding.provider));
        encoded.push_str(&format!("form = \"{}\"\n", binding.form));
        encoded.push_str("targets = [");
        for (index, target) in binding.targets.iter().enumerate() {
            if index != 0 {
                encoded.push_str(", ");
            }
            encoded.push('"');
            encoded.push_str(target);
            encoded.push('"');
        }
        encoded.push_str("]\n\n");
    }
    for (role, package) in SYSTEM_RELEASE {
        encoded.push_str("[[system_release_package]]\n");
        encoded.push_str(&format!("role = \"{role}\"\n"));
        encoded.push_str(&format!("package = \"{package}\"\n\n"));
    }
    if encoded.ends_with("\n\n") {
        encoded.pop();
    }
    Ok(encoded)
}

fn classified_package_dependencies(
    workspace: &Workspace,
    component: &Component,
) -> Result<Vec<(String, &'static str)>, String> {
    let action = component.rust_action.as_ref().ok_or_else(|| {
        format!(
            "DependencyClassificationActionMissing {{ package: {} }}",
            component.id
        )
    })?;
    let mut classified = Vec::new();
    for external in &action.externs {
        if external.test_only {
            continue;
        }
        let provider = workspace
            .components
            .iter()
            .find(|candidate| candidate.cargo_package == external.package)
            .ok_or_else(|| {
                format!(
                    "DependencyClassificationProviderMissing {{ package: {}, dependency: {} }}",
                    component.id, external.package
                )
            })?;
        if provider.class == "SHARED" && provider.id.starts_with("org.mrml.interface.") {
            continue;
        }
        let class = match component.id.as_str() {
            "org.mrml.system.bootloader" | "org.mrml.library.uefi" => "BOOT_BOUND",
            "org.mrml.system.service-image" => "SYSTEM_RELEASE_BOUND",
            _ => "STATIC_RUNTIME",
        };
        classified.push((provider.id.clone(), class));
    }
    classified.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(classified)
}
