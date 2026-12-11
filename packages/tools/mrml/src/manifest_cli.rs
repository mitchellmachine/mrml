use crate::manifest::Document as ManifestDocument;
use crate::manifest_input::read_bounded_manifest;
use crate::{
    Workspace, manifest_error, migration, verify_native_graph, workspace_lock, workspace_lock_file,
};
use std::fs;
use std::io::Write;
use std::path::Path;

pub(super) fn run(workspace: &Workspace, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("check") if args.len() == 1 => {
            let graph = verify_native_graph(workspace)?;
            println!(
                "manifest|status=PASS|format=mrml|version=2|components={}|dependencies={}",
                workspace.components.len(),
                graph.dependency_count
            );
            Ok(())
        }
        Some("fmt") => {
            let check = args.get(1).map(String::as_str) == Some("--check");
            if args.len() > usize::from(check) + 1 {
                return Err("ManifestUsageError { expected: fmt [--check] }".into());
            }
            let mut paths = vec![workspace.root.join("mrml.toml")];
            paths.extend(
                workspace
                    .components
                    .iter()
                    .map(|component| workspace.root.join(&component.path).join("mrml.toml")),
            );
            let mut changed = 0_usize;
            for path in paths {
                let label = path
                    .strip_prefix(&workspace.root)
                    .unwrap_or(&path)
                    .to_string_lossy();
                let text = read_bounded_manifest(&path, &label)?;
                let canonical = ManifestDocument::parse(text.as_bytes())
                    .map_err(|error| manifest_error(&label, error))?
                    .canonical();
                if text != canonical {
                    changed = changed.checked_add(1).ok_or("ManifestCountOverflow")?;
                    if !check {
                        let mut output = fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .open(&path)
                            .map_err(|error| {
                                format!("ManifestWriteError {{ file: {label}, detail: {error} }}")
                            })?;
                        output.write_all(canonical.as_bytes()).map_err(|error| {
                            format!("ManifestWriteError {{ file: {label}, detail: {error} }}")
                        })?;
                        output.sync_all().map_err(|error| {
                            format!("ManifestSyncError {{ file: {label}, detail: {error} }}")
                        })?;
                    }
                }
            }
            if check && changed != 0 {
                return Err(format!("ManifestFormattingRequired {{ files: {changed} }}"));
            }
            println!("manifest-fmt|status=PASS|changed={changed}|check={check}");
            Ok(())
        }
        Some("lock") => {
            let check = args.get(1).map(String::as_str) == Some("--check");
            if args.len() > usize::from(check) + 1 {
                return Err("ManifestUsageError { expected: lock [--check] }".into());
            }
            lock(workspace, check)
        }
        Some("migrate") if args.len() == 3 => {
            let packages = migration::migrate(Path::new(&args[1]), Path::new(&args[2]))?;
            println!("manifest-migrate|status=PASS|source=v1|destination=v2|packages={packages}");
            Ok(())
        }
        _ => Err(
            "ManifestUsageError { expected: check | fmt [--check] | lock [--check] | migrate }"
                .into(),
        ),
    }
}

fn lock(workspace: &Workspace, check: bool) -> Result<(), String> {
    let encoded = workspace_lock::render(workspace)?;
    workspace_lock_file::reconcile(&workspace.root.join("mrml.lock"), &encoded, check)?;
    println!(
        "manifest-lock|status=PASS|packages={}|interfaces={}|check={check}",
        workspace.components.len(),
        workspace.interface_bindings.len()
    );
    Ok(())
}
