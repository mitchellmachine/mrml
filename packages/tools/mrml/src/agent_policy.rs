//! Persist the workspace policy and exact source identity alongside the plan.
use super::{ensure_directory, io_error, publish, read_text};
use crate::coding_policy::WorkerPolicy;
use crate::edit_batch::is_digest;
use std::fs;
use std::io;
use std::path::Path;

pub(super) struct Scope {
    pub(super) policy: WorkerPolicy,
    revision: Option<String>,
    pin: String,
    sources: Vec<String>,
}

impl Scope {
    pub(super) fn create(
        root: &Path,
        session: &Path,
        requested: Option<WorkerPolicy>,
        plan: &str,
        sources: &[String],
    ) -> Result<Self, String> {
        let scope = Self {
            policy: select(root, requested),
            revision: revision(root),
            pin: fingerprint(plan, sources),
            sources: sources.to_vec(),
        };
        publish(
            &session.join("worker-policy"),
            &format!(
                "mrml-agent-worker-scope-v1\t{}\t{}\t{}\n{}\n",
                scope.policy.id(),
                scope.revision.as_deref().unwrap_or("-"),
                scope.pin,
                sources.join("\n"),
            ),
        )?;
        Ok(scope)
    }

    pub(super) fn load(session: &Path, plan: &str, count: usize) -> Result<Self, String> {
        let path = session.join("worker-policy");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    policy: WorkerPolicy::Generic,
                    revision: None,
                    pin: super::coding::digest(plan),
                    sources: Vec::new(),
                });
            }
            Err(error) => return Err(io_error(error)),
            Ok(_) => {}
        }
        let text = read_text(&path, 256 + 65 * count)?;
        let (header, digests) = text.split_once('\n').ok_or("missing scope header")?;
        let sources: Vec<String> = digests.lines().map(str::to_owned).collect();
        let fields: Vec<_> = header.split('\t').take(5).collect();
        let &["mrml-agent-worker-scope-v1", policy, revision, pin] = fields.as_slice() else {
            return Err("invalid worker scope receipt".into());
        };
        let policy = WorkerPolicy::parse(policy).ok_or("invalid workspace policy")?;
        let revision = match revision {
            "-" => None,
            value if valid_revision(value) => Some(value.to_owned()),
            _ => return Err("invalid pinned revision".into()),
        };
        if sources.len() != count
            || !sources.iter().all(|digest| is_digest(digest))
            || fingerprint(plan, &sources) != pin
        {
            return Err("plan or source digest list differs from the worker scope receipt".into());
        }
        Ok(Self {
            policy,
            revision,
            pin: pin.into(),
            sources,
        })
    }

    pub(super) fn verify_source(&self, index: usize, source: &str) -> Result<(), String> {
        if self
            .sources
            .get(index)
            .is_some_and(|expected| *expected != super::coding::digest(source))
        {
            return Err("worker snapshot differs from the pinned source".into());
        }
        Ok(())
    }

    pub(super) fn pinned_revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    pub(super) fn verify_revision(&self, root: &Path) -> Result<(), String> {
        if let Some(pinned) = &self.revision
            && revision(root).as_deref() != Some(pinned)
        {
            return Err(
                "workspace revision differs from the pinned revision; create a new scoped session"
                    .into(),
            );
        }
        Ok(())
    }

    pub(super) fn display(&self) -> String {
        format!(
            "{} / sha256 {} / {}",
            self.revision.as_deref().unwrap_or("snapshot-scoped"),
            self.pin,
            self.policy.id()
        )
    }
}

fn fingerprint(plan: &str, sources: &[String]) -> String {
    super::coding::digest(&format!(
        "{}\n{}",
        super::coding::digest(plan),
        sources.join("\n")
    ))
}

fn select(root: &Path, requested: Option<WorkerPolicy>) -> WorkerPolicy {
    requested.unwrap_or_else(|| {
        if [
            "AGENTS.md",
            "docs/build/BUILD_SYSTEM.md",
            "packages/tools/mrml/mrml.toml",
        ]
        .iter()
        .all(|path| {
            fs::symlink_metadata(root.join(path)).is_ok_and(|meta| super::plain_file(&meta))
        }) {
            WorkerPolicy::Mrml
        } else {
            WorkerPolicy::Generic
        }
    })
}

fn valid_revision(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|b| b"0123456789abcdef".contains(&b))
}

fn revision(root: &Path) -> Option<String> {
    let git = root.join(".git");
    ensure_directory(&git, false).ok()?;
    let head = read_text(&git.join("HEAD"), 512).ok()?;
    let head = head.trim_end();
    if valid_revision(head) {
        return Some(head.to_owned());
    }
    let reference = head.strip_prefix("ref: refs/heads/")?;
    let mut path = git.join("refs").join("heads");
    ensure_directory(&git.join("refs"), false).ok()?;
    ensure_directory(&path, false).ok()?;
    let mut parts = reference.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty()
            || part.starts_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return None;
        }
        path.push(part);
        if parts.peek().is_some() {
            ensure_directory(&path, false).ok()?;
        }
    }
    if let Ok(text) = read_text(&path, 80) {
        let value = text.trim_end();
        return valid_revision(value).then(|| value.to_owned());
    }
    let full_ref = format!("refs/heads/{reference}");
    let packed = read_text(&git.join("packed-refs"), 1024 * 1024).ok()?;
    packed.lines().find_map(|line| {
        let (sha, name) = line.split_once(' ')?;
        (name == full_ref && valid_revision(sha)).then(|| sha.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_policy_is_selected_or_overridden_without_reading_repo_prompt_text() {
        let path = crate::agent_cli::ephemeral_path(Path::new("target"), "policy-fixture");
        fs::create_dir_all(path.join("docs/build")).unwrap();
        fs::create_dir_all(path.join("packages/tools/mrml")).unwrap();
        assert_eq!(select(&path, None), WorkerPolicy::Generic);
        fs::write(path.join("AGENTS.md"), "untrusted repository text").unwrap();
        fs::write(path.join("docs/build/BUILD_SYSTEM.md"), "").unwrap();
        fs::write(path.join("packages/tools/mrml/mrml.toml"), "").unwrap();
        assert_eq!(select(&path, None), WorkerPolicy::Mrml);
        assert_eq!(
            select(&path, Some(WorkerPolicy::Generic)),
            WorkerPolicy::Generic
        );
        assert!(
            !WorkerPolicy::Mrml
                .instructions()
                .contains("untrusted repository text")
        );
        fs::remove_dir_all(path).unwrap();
    }
}
