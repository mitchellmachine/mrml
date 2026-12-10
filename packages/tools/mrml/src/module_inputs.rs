//! Source ownership inventory. This is not a build graph or a trust check.

use super::{OutputMode, Workspace, clean, input_audit};
use std::collections::BTreeMap;

fn lexical_target(source: &str, declared: &str) -> Option<String> {
    if !declared.ends_with(".rs")
        || declared.starts_with('/')
        || !declared
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
    {
        return None;
    }

    let (parent, _) = source.rsplit_once('/')?;
    let mut parts: Vec<&str> = parent.split('/').collect();
    for part in declared.split('/') {
        match part {
            "" => return None,
            "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

pub(super) fn inventory(workspace: &Workspace, mode: OutputMode) -> Result<(), String> {
    let mut sources = BTreeMap::new();
    for component in &workspace.components {
        input_audit::visit_rust_sources(&workspace.root, &component.path, |path| {
            let name = input_audit::source_name(&workspace.root, path)?;
            let previous = sources.entry(name).or_insert(component);
            if previous.path.len() < component.path.len() {
                *previous = component;
            }
            Ok(())
        })?;
    }

    let (mut same, mut cross, mut unknown) = (0_usize, 0_usize, 0_usize);
    for (source, owner) in &sources {
        let text = input_audit::read_source(&workspace.root.join(source))?;
        for (line, declared) in input_audit::literal_module_paths(&text)? {
            let target = lexical_target(source, &declared);
            let provider = target.as_ref().and_then(|target| sources.get(target));
            let relation = match provider {
                Some(provider) if provider.id == owner.id => {
                    same += 1;
                    continue;
                }
                Some(_) => {
                    cross += 1;
                    "cross-component"
                }
                None => {
                    unknown += 1;
                    "unresolved"
                }
            };
            if mode == OutputMode::Structured {
                println!(
                    "module-path|relation={relation}|component={}|source={}|line={line}|declared={}|lexical_target={}|target_component={}",
                    clean(&owner.id),
                    clean(source),
                    clean(&declared),
                    clean(target.as_deref().unwrap_or("-")),
                    provider.map_or("-", |component| component.id.as_str())
                );
            } else {
                println!(
                    "{}:{} ({}) -> {} [{}]",
                    clean(source),
                    line,
                    clean(&owner.id),
                    clean(target.as_deref().unwrap_or(&declared)),
                    provider.map_or("unresolved", |component| component.id.as_str())
                );
            }
        }
    }
    if mode == OutputMode::Structured {
        println!(
            "module-path-inventory|scope=literal-source-relative|same_component={same}|cross_component={cross}|unresolved={unknown}"
        );
    } else {
        println!(
            "Literal module paths (lexical only, not compiler-resolved): {same} same component, {cross} cross-component, {unknown} unresolved."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_direct_literal_module_path_attributes() {
        let text = r##"
            // #[path = "ignored.rs"] mod ignore;
            const NOTE: &str = r#"#[path = "ignored.rs"] mod ignore;"#;
            #[cfg(windows)]
            #[path = "../peer.rs"] mod peer;
            #[cfg_attr(unix, path = "conditional.rs")] mod conditional;
        "##;
        assert_eq!(
            input_audit::literal_module_paths(text).unwrap(),
            [(5, "../peer.rs".to_owned())]
        );
    }

    #[test]
    fn lexical_target_stays_inside_the_workspace() {
        let source = "packages/tool/src/main.rs";
        assert_eq!(
            lexical_target(source, "./sub/file.rs").as_deref(),
            Some("packages/tool/src/sub/file.rs")
        );
        assert_eq!(
            lexical_target(source, "../../library/src/mod.rs").as_deref(),
            Some("packages/library/src/mod.rs")
        );
        for path in [
            "/abs.rs",
            "../../../../outside.rs",
            "C:/abs.rs",
            "dir//file.rs",
            "../data.txt",
            "dir\\file.rs",
        ] {
            assert_eq!(lexical_target(source, path), None, "{path}");
        }
    }
}
