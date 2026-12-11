use crate::isolation::IsolationPolicy;
use crate::manifest::{self, Document as ManifestDocument};
use crate::manifest_input::read_bounded_manifest;
use crate::manifest_records;
use crate::{
    InterfaceBindingLock, MAX_COMPONENTS, declared_build_inputs, input_audit, manifest_error,
    safe_relative_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAX_WORKSPACE_BYTES: u64 = 1024 * 1024;
const MAX_DISCOVERY_DIRECTORIES: usize = 4096;

pub(super) struct ManifestDeclarations {
    pub(super) records: Vec<Vec<String>>,
    pub(super) interface_bindings: Vec<InterfaceBindingLock>,
    pub(super) isolation_policies: BTreeMap<String, IsolationPolicy>,
    pub(super) build_inputs: BTreeMap<String, Vec<input_audit::DeclaredInputSite>>,
}

fn audit_workspace_admission(root: &Path, admitted: &BTreeSet<String>) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0_usize;
    while let Some(directory) = pending.pop() {
        visited = visited.checked_add(1).ok_or("WorkspaceDiscoveryOverflow")?;
        if visited > MAX_DISCOVERY_DIRECTORIES {
            return Err(format!(
                "WorkspaceDiscoveryLimit {{ limit: {MAX_DISCOVERY_DIRECTORIES} }}"
            ));
        }
        let entries = fs::read_dir(&directory).map_err(|error| {
            format!(
                "WorkspaceDiscoveryReadError {{ directory: {}, detail: {error} }}",
                directory.display()
            )
        })?;
        for entry in entries {
            let entry = entry
                .map_err(|error| format!("WorkspaceDiscoveryEntryError {{ detail: {error} }}"))?;
            let file_type = entry
                .file_type()
                .map_err(|error| format!("WorkspaceDiscoveryTypeError {{ detail: {error} }}"))?;
            let name = entry.file_name();
            if file_type.is_dir() {
                if name != ".git" && name != "target" {
                    pending.push(entry.path());
                }
                continue;
            }
            if file_type.is_symlink() || name != "mrml.toml" || directory == root {
                continue;
            }
            let relative = directory
                .strip_prefix(root)
                .map_err(|_| "WorkspaceDiscoveryEscape".to_owned())?
                .to_string_lossy()
                .replace('\\', "/");
            if !admitted.contains(&relative) {
                return Err(format!(
                    "WorkspaceManifestNotAdmitted {{ path: {relative}/mrml.toml }}"
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn load(root: &Path) -> Result<ManifestDeclarations, String> {
    let root_text = read_bounded_manifest(&root.join("mrml.toml"), "mrml.toml")?;
    let root_document = ManifestDocument::parse(root_text.as_bytes())
        .map_err(|error| manifest_error("mrml.toml", error))?;
    let workspace = root_document
        .section("workspace")
        .map_err(|error| manifest_error("mrml.toml", error))?;
    let members = workspace
        .strings("members")
        .map_err(|error| manifest_error("mrml.toml", error))?;
    if members.len() > MAX_COMPONENTS {
        return Err(format!("ComponentCountLimit {{ limit: {MAX_COMPONENTS} }}"));
    }
    let mut seen = BTreeSet::new();
    let mut declarations = Vec::new();
    let mut declaration_bytes = 0_usize;
    let mut interface_definitions = BTreeMap::new();
    let mut providers = Vec::new();
    let mut requirements = Vec::new();
    let mut isolation_policies = BTreeMap::new();
    let mut build_inputs = BTreeMap::new();
    for member in members {
        if !safe_relative_path(member) || !seen.insert(member.clone()) {
            return Err(format!("InvalidWorkspaceMember {{ path: {member} }}"));
        }
        let relative = format!("{member}/mrml.toml");
        let manifest_text = read_bounded_manifest(&root.join(&relative), &relative)?;
        let document = ManifestDocument::parse(manifest_text.as_bytes())
            .map_err(|error| manifest_error(&relative, error))?;
        let package = document
            .section("package")
            .map_err(|error| manifest_error(&relative, error))?;
        let package_id = package
            .string("id")
            .map_err(|error| manifest_error(&relative, error))?;
        let package_kind = package
            .string("kind")
            .map_err(|error| manifest_error(&relative, error))?;
        let isolation = IsolationPolicy::parse(&document, package_kind, package_id)?;
        if isolation_policies
            .insert(package_id.to_owned(), isolation)
            .is_some()
        {
            return Err(format!(
                "DuplicateIsolationPolicy {{ package: {package_id} }}"
            ));
        }
        let package_inputs = declared_build_inputs(&document, package_id, member, root, &relative)?;
        if build_inputs
            .insert(package_id.to_owned(), package_inputs)
            .is_some()
        {
            return Err(format!(
                "DuplicateBuildInputPolicy {{ package: {package_id} }}"
            ));
        }
        let target_families: Vec<_> = document
            .array_sections("target")
            .map(manifest_records::target_family)
            .collect::<Result<_, _>>()?;
        if let Some(interface) = document
            .sections
            .iter()
            .find(|section| !section.array && section.name == "interface")
        {
            let generation = interface
                .integer("generation")
                .map_err(|error| manifest_error(&relative, error))?;
            let fingerprint = interface
                .string("fingerprint")
                .map_err(|error| manifest_error(&relative, error))?;
            if interface_definitions
                .insert(package_id.to_owned(), (generation, fingerprint.to_owned()))
                .is_some()
            {
                return Err(format!("DuplicateInterface {{ interface: {package_id} }}"));
            }
        }
        for provider in document.array_sections("provides") {
            let binding = interface_binding(provider, &relative)?;
            let form = interface_form(provider, &relative)?;
            providers.push((
                package_id.to_owned(),
                provider
                    .string("interface")
                    .map_err(|error| manifest_error(&relative, error))?
                    .to_owned(),
                provider
                    .integer("generation")
                    .map_err(|error| manifest_error(&relative, error))?,
                provider
                    .string("fingerprint")
                    .map_err(|error| manifest_error(&relative, error))?
                    .to_owned(),
                binding.to_owned(),
                form.to_owned(),
                target_families.clone(),
            ));
        }
        for requirement in document.array_sections("requires") {
            let binding = interface_binding(requirement, &relative)?;
            let form = interface_form(requirement, &relative)?;
            let multiplicity = interface_multiplicity(requirement, &relative)?;
            validate_dynamic_requirement(package_kind, package_id)?;
            requirements.push((
                package_id.to_owned(),
                requirement
                    .string("interface")
                    .map_err(|error| manifest_error(&relative, error))?
                    .to_owned(),
                requirement
                    .integer("generation")
                    .map_err(|error| manifest_error(&relative, error))?,
                requirement
                    .string("fingerprint")
                    .map_err(|error| manifest_error(&relative, error))?
                    .to_owned(),
                binding.to_owned(),
                form.to_owned(),
                multiplicity.to_owned(),
                target_families.clone(),
            ));
        }
        for declaration in manifest_records::translate(&document, member, &relative)? {
            let record_bytes = declaration.iter().map(String::len).sum::<usize>();
            let next = declaration_bytes
                .checked_add(record_bytes)
                .ok_or("WorkspaceSizeOverflow")?;
            if next as u64 > MAX_WORKSPACE_BYTES {
                return Err(format!(
                    "WorkspaceSizeLimit {{ bytes: {next}, limit: {MAX_WORKSPACE_BYTES} }}"
                ));
            }
            declaration_bytes = next;
            declarations.push(declaration);
        }
    }
    audit_workspace_admission(root, &seen)?;
    for (provider, interface, generation, fingerprint, _, _, _) in &providers {
        if interface_definitions.get(interface) != Some(&(*generation, fingerprint.clone())) {
            return Err(format!(
                "InterfaceProviderInvalid {{ provider: {provider}, interface: {interface}, generation: {generation} }}"
            ));
        }
    }
    for (consumer, interface, generation, fingerprint, binding, form, _, targets) in &requirements {
        if interface_definitions.get(interface) != Some(&(*generation, fingerprint.clone())) {
            return Err(format!(
                "InterfaceRequirementInvalid {{ consumer: {consumer}, interface: {interface}, generation: {generation} }}"
            ));
        }
        if !providers.iter().any(
            |(
                _,
                provided,
                provider_generation,
                provider_fingerprint,
                provider_binding,
                provider_form,
                provider_targets,
            )| {
                provided == interface
                    && provider_generation == generation
                    && provider_fingerprint == fingerprint
                    && provider_binding == binding
                    && provider_form == form
                    && targets
                        .iter()
                        .all(|target| provider_targets.contains(target))
            },
        ) {
            return Err(format!(
                "InterfaceUnavailable {{ consumer: {consumer}, interface: {interface}, generation: {generation} }}"
            ));
        }
    }
    let mut interface_bindings = Vec::new();
    for (consumer, interface, generation, fingerprint, binding, form, multiplicity, targets) in
        requirements
    {
        let matching = providers
            .iter()
            .filter(
                |(
                    _,
                    provided,
                    provider_generation,
                    provider_fingerprint,
                    provider_binding,
                    provider_form,
                    provider_targets,
                )| {
                    provided == &interface
                        && provider_generation == &generation
                        && provider_fingerprint == &fingerprint
                        && provider_binding == &binding
                        && provider_form == &form
                        && targets
                            .iter()
                            .all(|target| provider_targets.contains(target))
                },
            )
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Err(format!(
                "InterfaceUnavailable {{ consumer: {consumer}, interface: {interface}, generation: {generation} }}"
            ));
        }
        if multiplicity == "one" && matching.len() != 1 {
            return Err(format!(
                "InterfaceProviderAmbiguous {{ consumer: {consumer}, interface: {interface}, providers: {} }}",
                matching.len()
            ));
        }
        for provider in matching {
            interface_bindings.push(InterfaceBindingLock {
                consumer: consumer.clone(),
                interface: interface.clone(),
                generation,
                fingerprint: fingerprint.clone(),
                provider: provider.0.clone(),
                form: form.clone(),
                targets: targets.iter().map(|target| (*target).to_owned()).collect(),
            });
        }
    }
    interface_bindings.sort_by(|left, right| {
        (&left.consumer, &left.interface, &left.provider).cmp(&(
            &right.consumer,
            &right.interface,
            &right.provider,
        ))
    });
    Ok(ManifestDeclarations {
        records: declarations,
        interface_bindings,
        isolation_policies,
        build_inputs,
    })
}

fn interface_binding<'a>(
    section: &'a manifest::Section,
    relative: &str,
) -> Result<&'a str, String> {
    let binding = section
        .string("binding")
        .map_err(|error| manifest_error(relative, error))?;
    if binding != "dynamic" {
        return Err(format!(
            "InterfaceBindingInvalid {{ file: {relative}, binding: {binding} }}"
        ));
    }
    Ok(binding)
}

fn interface_form<'a>(section: &'a manifest::Section, relative: &str) -> Result<&'a str, String> {
    let form = section
        .string("form")
        .map_err(|error| manifest_error(relative, error))?;
    if !matches!(form, "in-process" | "isolated-service") {
        return Err(format!(
            "InterfaceFormInvalid {{ file: {relative}, form: {form} }}"
        ));
    }
    Ok(form)
}

fn interface_multiplicity<'a>(
    section: &'a manifest::Section,
    relative: &str,
) -> Result<&'a str, String> {
    let multiplicity = section
        .optional_string("multiplicity")
        .map_err(|error| manifest_error(relative, error))?
        .unwrap_or("one");
    if !matches!(multiplicity, "one" | "many") {
        return Err(format!(
            "InterfaceMultiplicityInvalid {{ file: {relative}, multiplicity: {multiplicity} }}"
        ));
    }
    Ok(multiplicity)
}

fn validate_dynamic_requirement(package_kind: &str, package_id: &str) -> Result<(), String> {
    if package_kind == "bootloader" {
        return Err(format!("BootDependencyInvalid {{ package: {package_id} }}"));
    }
    if package_kind == "recovery" {
        return Err(format!(
            "RecoveryDependencyInvalid {{ package: {package_id} }}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_binding_form_is_explicit_and_bounded() {
        let in_process = ManifestDocument::parse(
            b"[manifest]\nformat = \"mrml\"\nversion = 2\n\n[[requires]]\nbinding = \"dynamic\"\nform = \"in-process\"\n",
        )
        .unwrap();
        let section = in_process.array_sections("requires").next().unwrap();
        assert_eq!(interface_binding(section, "fixture"), Ok("dynamic"));
        assert_eq!(interface_form(section, "fixture"), Ok("in-process"));
        assert_eq!(interface_multiplicity(section, "fixture"), Ok("one"));

        let many = ManifestDocument::parse(
            b"[manifest]\nformat = \"mrml\"\nversion = 2\n\n[[requires]]\nbinding = \"dynamic\"\nform = \"isolated-service\"\nmultiplicity = \"many\"\n",
        )
        .unwrap();
        assert_eq!(
            interface_multiplicity(many.array_sections("requires").next().unwrap(), "fixture"),
            Ok("many")
        );
        let invalid = ManifestDocument::parse(
            b"[manifest]\nformat = \"mrml\"\nversion = 2\n\n[[requires]]\nbinding = \"dynamic\"\nform = \"isolated-service\"\nmultiplicity = \"ambient\"\n",
        )
        .unwrap();
        assert!(
            interface_multiplicity(
                invalid.array_sections("requires").next().unwrap(),
                "fixture"
            )
            .is_err()
        );

        let isolated = ManifestDocument::parse(
            b"[manifest]\nformat = \"mrml\"\nversion = 2\n\n[[provides]]\nbinding = \"dynamic\"\nform = \"isolated-service\"\n",
        )
        .unwrap();
        assert_eq!(
            interface_form(
                isolated.array_sections("provides").next().unwrap(),
                "fixture"
            ),
            Ok("isolated-service")
        );

        for invalid in ["static", "path", "dll", "service.exe"] {
            let text = format!(
                "[manifest]\nformat = \"mrml\"\nversion = 2\n\n[[requires]]\nbinding = \"dynamic\"\nform = \"{invalid}\"\n"
            );
            let document = ManifestDocument::parse(text.as_bytes()).unwrap();
            assert!(
                interface_form(
                    document.array_sections("requires").next().unwrap(),
                    "fixture"
                )
                .is_err()
            );
        }
        assert!(validate_dynamic_requirement("library", "org.mrml.zim").is_ok());
        assert_eq!(
            validate_dynamic_requirement("bootloader", "org.mrml.system.bootloader"),
            Err("BootDependencyInvalid { package: org.mrml.system.bootloader }".to_owned())
        );
        assert_eq!(
            validate_dynamic_requirement("recovery", "org.mrml.system.recovery"),
            Err("RecoveryDependencyInvalid { package: org.mrml.system.recovery }".to_owned())
        );
    }
}
