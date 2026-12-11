use crate::manifest::{Document as ManifestDocument, Section};
use crate::{InputCounts, manifest_error, rust_identifier};

pub(super) fn target_family(section: &Section) -> Result<&'static str, String> {
    let environment = section
        .string("environment")
        .map_err(|error| manifest_error("target", error))?;
    let arch = section
        .string("arch")
        .map_err(|error| manifest_error("target", error))?;
    if arch != "x86_64" && environment != "gpu" {
        return Err(format!(
            "ManifestTargetUnsupported {{ environment: {environment}, arch: {arch} }}"
        ));
    }
    match environment {
        "windows" => Ok("WINDOWS"),
        "linux" => Ok("LINUX"),
        "mrml" => Ok("MRML_NATIVE"),
        "uefi" => Ok("UEFI"),
        "gpu" if section.optional_string("toolchain").ok().flatten() == Some("cuda-nvidia") => {
            Ok("CUDA")
        }
        _ => Err(format!(
            "ManifestTargetUnsupported {{ environment: {environment}, arch: {arch} }}"
        )),
    }
}

fn v2_build_class(kind: &str, profile: &str) -> Result<&'static str, String> {
    match (kind, profile) {
        ("bootstrap-tool", "host-tool") => Ok("BOOTSTRAP_ONLY"),
        ("compiler", "compiler") => Ok("COMPILER"),
        ("application", "system-application")
        | ("kernel", "kernel")
        | ("service", "system-service") => Ok("MRML_NATIVE"),
        ("bootloader", "uefi") => Ok("UEFI"),
        ("library", "gpu-kernel") => Ok("GPU"),
        ("test", "test") => Ok("TEST"),
        ("library", "library") | ("interface", "interface") => Ok("SHARED"),
        ("application", "host-tool") | ("tool", "host-tool") | ("vmm", "vmm") => {
            Ok("HOST_WINDOWS_LINUX")
        }
        ("experiment", "host-tool") | ("experiment", "vmm") => Ok("EXPERIMENT"),
        _ => Err(format!(
            "ManifestPackageProfileInvalid {{ kind: {kind}, profile: {profile} }}"
        )),
    }
}

pub(super) fn translate(
    document: &ManifestDocument,
    member: &str,
    file: &str,
) -> Result<Vec<Vec<String>>, String> {
    let package = document
        .section("package")
        .map_err(|error| manifest_error(file, error))?;
    let id = package
        .string("id")
        .map_err(|error| manifest_error(file, error))?;
    let name = package
        .string("name")
        .map_err(|error| manifest_error(file, error))?;
    let kind = package
        .string("kind")
        .map_err(|error| manifest_error(file, error))?;
    let profile = package
        .string("profile")
        .map_err(|error| manifest_error(file, error))?;
    let default = package
        .boolean("default")
        .map_err(|error| manifest_error(file, error))?;
    let class = v2_build_class(kind, profile)?;
    let targets: Vec<_> = document
        .array_sections("target")
        .map(target_family)
        .collect::<Result<_, _>>()?;
    if targets.is_empty() {
        return Err(format!("ManifestTargetMissing {{ package: {id} }}"));
    }
    let features: Vec<_> = document
        .array_sections("feature")
        .map(|section| {
            section
                .string("name")
                .map(str::to_owned)
                .map_err(|error| manifest_error(file, error))
        })
        .collect::<Result<_, _>>()?;
    let outputs: Vec<_> = document
        .array_sections("artifact")
        .map(|section| {
            Ok(format!(
                "{}:{}",
                section
                    .string("name")
                    .map_err(|error| manifest_error(file, error))?,
                section
                    .string("kind")
                    .map_err(|error| manifest_error(file, error))?
            ))
        })
        .collect::<Result<_, String>>()?;
    let dependencies: Vec<_> = document
        .array_sections("dependency")
        .filter(|section| section.optional_string("scope").ok().flatten() == Some("compile"))
        .map(|section| {
            section
                .string("compile_name")
                .map(str::to_owned)
                .map_err(|error| manifest_error(file, error))
        })
        .collect::<Result<_, _>>()?;
    let mut input_counts = InputCounts::default();
    for input in document.array_sections("build_input") {
        match input
            .string("kind")
            .map_err(|error| manifest_error(file, error))?
        {
            "build-script" => input_counts.build_scripts += 1,
            "proc-macro" => input_counts.proc_macros += 1,
            "native-link" => input_counts.native_links += 1,
            "compile-env" => input_counts.compile_env += 1,
            "included-file" => input_counts.included_files += 1,
            "external-command" => input_counts.external_commands += 1,
            other => {
                return Err(format!(
                    "ManifestBuildInputInvalid {{ package: {id}, kind: {other} }}"
                ));
            }
        }
    }
    let mut declarations = vec![vec![
        "component".into(),
        id.into(),
        member.into(),
        name.into(),
        class.into(),
        targets.join(","),
        default.to_string(),
        dependencies.join(","),
        features.join(","),
        outputs.join(","),
        input_counts.structured(),
    ]];
    let rust = document
        .section("rust")
        .map_err(|error| manifest_error(file, error))?;
    let mut externs = Vec::new();
    for dependency in document
        .array_sections("dependency")
        .filter(|section| section.optional_string("scope").ok().flatten() == Some("compile"))
    {
        let compile_name = dependency
            .string("compile_name")
            .map_err(|error| manifest_error(file, error))?;
        let alias = dependency
            .string("alias")
            .map_err(|error| manifest_error(file, error))?;
        let targets = dependency
            .optional_strings("targets")
            .map_err(|error| manifest_error(file, error))?;
        let mut encoded = format!(
            "{compile_name}={alias}@{}",
            if targets.is_empty() {
                "*".into()
            } else {
                targets.join(",")
            }
        );
        if let Some(feature) = dependency
            .optional_string("feature")
            .map_err(|error| manifest_error(file, error))?
        {
            encoded.push('?');
            encoded.push_str(feature);
        }
        if let Some(provider_profile) = dependency
            .optional_string("provider_profile")
            .map_err(|error| manifest_error(file, error))?
        {
            encoded.push('#');
            encoded.push_str(provider_profile);
        }
        if dependency
            .optional_boolean("test_only")
            .map_err(|error| manifest_error(file, error))?
            == Some(true)
        {
            encoded.push_str("!test");
        }
        if let Some(profile) = dependency
            .optional_string("test_provider_profile")
            .map_err(|error| manifest_error(file, error))?
        {
            if !rust_identifier(profile) || encoded.ends_with("!test") {
                return Err(format!(
                    "InvalidTestProviderProfile {{ profile: {profile} }}"
                ));
            }
            encoded.push_str("!root=");
            encoded.push_str(profile);
        }
        externs.push(encoded);
    }
    declarations.push(vec![
        "action".into(),
        id.into(),
        rust.string("crate_name")
            .map_err(|error| manifest_error(file, error))?
            .into(),
        rust.string("crate_type")
            .map_err(|error| manifest_error(file, error))?
            .into(),
        rust.string("source")
            .map_err(|error| manifest_error(file, error))?
            .into(),
        externs.join(";"),
    ]);
    for (section_name, record_name) in [("test", "test"), ("benchmark", "benchmark")] {
        for section in document.array_sections(section_name) {
            declarations.push(vec![
                record_name.into(),
                id.into(),
                section
                    .string("name")
                    .map_err(|error| manifest_error(file, error))?
                    .into(),
                section
                    .string("source")
                    .map_err(|error| manifest_error(file, error))?
                    .into(),
                section
                    .boolean("self_extern")
                    .map_err(|error| manifest_error(file, error))?
                    .to_string(),
            ]);
        }
    }
    for section in document.array_sections("example") {
        let targets = section
            .optional_strings("targets")
            .map_err(|error| manifest_error(file, error))?;
        let feature = section
            .optional_string("feature")
            .map_err(|error| manifest_error(file, error))?
            .unwrap_or("");
        let mut record = vec![
            "example".into(),
            id.into(),
            section
                .string("name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("source")
                .map_err(|error| manifest_error(file, error))?
                .into(),
        ];
        if !targets.is_empty() || !feature.is_empty() {
            record.push(if targets.is_empty() {
                "*".into()
            } else {
                targets.join(",")
            });
            record.push(feature.into());
        }
        declarations.push(record);
    }
    for section in document.array_sections("binary") {
        let targets = section
            .optional_strings("targets")
            .map_err(|error| manifest_error(file, error))?;
        let feature = section
            .optional_string("feature")
            .map_err(|error| manifest_error(file, error))?;
        let mut record = vec![
            "binary".into(),
            id.into(),
            section
                .string("output")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("crate_name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("source")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .boolean("self_extern")
                .map_err(|error| manifest_error(file, error))?
                .to_string(),
        ];
        if !targets.is_empty() || feature.is_some() {
            record.push(if targets.is_empty() {
                "*".into()
            } else {
                targets.join(",")
            });
            record.push(feature.unwrap_or("").into());
        }
        declarations.push(record);
    }
    for section in document.array_sections("feature_set") {
        declarations.push(vec![
            "feature-set".into(),
            id.into(),
            section
                .strings("targets")
                .map_err(|error| manifest_error(file, error))?
                .join(","),
            section
                .optional_strings("features")
                .map_err(|error| manifest_error(file, error))?
                .join(","),
        ]);
    }
    for section in document.array_sections("feature_profile") {
        let mut declaration = vec![
            "feature-profile".into(),
            id.into(),
            section
                .string("name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .strings("targets")
                .map_err(|error| manifest_error(file, error))?
                .join(","),
            section
                .optional_strings("features")
                .map_err(|error| manifest_error(file, error))?
                .join(","),
        ];
        if let Some(consumer) = section
            .optional_string("direct_test_consumer")
            .map_err(|error| manifest_error(file, error))?
        {
            declaration.push(consumer.into());
        }
        declarations.push(declaration);
    }
    for section in document.array_sections("compile_env") {
        declarations.push(vec![
            "compile-env".into(),
            id.into(),
            section
                .string("name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("value")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            input_counts.compile_env.to_string(),
        ]);
    }
    for section in document.array_sections("absent_compile_env") {
        declarations.push(vec![
            "compile-env-absent".into(),
            id.into(),
            section
                .string("name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
        ]);
    }
    for (name, record) in [
        ("host_build", "host-builds"),
        ("projected_build", "projected-builds"),
        ("host_test", "host-tests"),
    ] {
        for section in document.array_sections(name) {
            declarations.push(vec![
                record.into(),
                id.into(),
                section
                    .strings("targets")
                    .map_err(|error| manifest_error(file, error))?
                    .join(","),
            ]);
        }
    }
    if let Ok(policy) = document.section("test_policy") {
        declarations.push(vec![
            "test-policy".into(),
            id.into(),
            policy
                .integer("stack_bytes")
                .map_err(|error| manifest_error(file, error))?
                .to_string(),
        ]);
    }
    for section in document.array_sections("target_triple") {
        declarations.push(vec![
            "target-triple".into(),
            id.into(),
            section
                .string("target")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("triple")
                .map_err(|error| manifest_error(file, error))?
                .into(),
        ]);
    }
    for section in document.array_sections("extern_profile") {
        declarations.push(vec![
            "extern-profile".into(),
            id.into(),
            section
                .string("compile_name")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("consumer")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("provider")
                .map_err(|error| manifest_error(file, error))?
                .into(),
        ]);
    }
    for section in document.array_sections("generated") {
        declarations.push(vec![
            "ptx".into(),
            id.into(),
            section
                .string("output")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("source")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("feature")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("compile_env")
                .map_err(|error| manifest_error(file, error))?
                .into(),
            section
                .string("default_arch")
                .map_err(|error| manifest_error(file, error))?
                .into(),
        ]);
    }
    Ok(declarations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_application_is_native_without_becoming_a_service() {
        assert_eq!(
            v2_build_class("application", "system-application"),
            Ok("MRML_NATIVE")
        );
        assert!(v2_build_class("service", "system-application").is_err());
        assert!(v2_build_class("application", "system-service").is_err());
    }

    #[test]
    fn translates_package_actions_and_features_in_record_order() {
        let document = ManifestDocument::parse(
            br#"[manifest]
format = "mrml"
version = 2

[package]
id = "org.mrml.fixture"
name = "fixture"
kind = "library"
profile = "library"
default = false

[[target]]
environment = "windows"
arch = "x86_64"

[[target]]
environment = "linux"
arch = "x86_64"

[rust]
crate_name = "fixture"
crate_type = "rlib"
source = "src/lib.rs"

[[dependency]]
scope = "compile"
compile_name = "mrml-base"
alias = "mrml_base"

[[feature]]
name = "sample"

[[feature_set]]
targets = ["LINUX"]
features = ["sample"]
"#,
        )
        .unwrap();
        let records = translate(&document, "fixture", "fixture/mrml.toml").unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| record[0].as_str())
                .collect::<Vec<_>>(),
            ["component", "action", "feature-set"]
        );
        assert_eq!(
            &records[0][1..10],
            [
                "org.mrml.fixture",
                "fixture",
                "fixture",
                "SHARED",
                "WINDOWS,LINUX",
                "false",
                "mrml-base",
                "sample",
                "",
            ]
        );
        assert_eq!(
            records[1],
            [
                "action",
                "org.mrml.fixture",
                "fixture",
                "rlib",
                "src/lib.rs",
                "mrml-base=mrml_base@*",
            ]
        );
        assert_eq!(
            records[2],
            ["feature-set", "org.mrml.fixture", "LINUX", "sample"]
        );
    }
}
