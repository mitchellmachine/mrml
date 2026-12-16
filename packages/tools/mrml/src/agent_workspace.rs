//! Reusable local worker projections and retirement checks.
#[path = "agent_retirement.rs"]
pub(super) mod retirement;
use super::{
    Phase, Session, coding::digest, ensure_directory, ephemeral_path, io_error, lock, publish,
    read_source, read_text, sync_directory,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const OWNER: &str = "owner-v1";

impl Session {
    fn worker_marker(&self, index: Option<usize>) -> Result<String, String> {
        let name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("missing session ID")?;
        let worker = index.map_or("-", |index| self.steps[index].id.as_str());
        Ok(format!(
            "mrml-worker-projection-v1\n{name}\n{worker}\n{}\n",
            self.scope.display()
        ))
    }

    fn workers_dir(&self, create: bool) -> Result<PathBuf, String> {
        let dir = self.path.join("workers");
        let marker = self.worker_marker(None)?;
        match fs::symlink_metadata(&dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                let draft = ephemeral_path(&self.path, "prepare-workers");
                fs::create_dir(&draft).map_err(io_error)?;
                publish(&draft.join(OWNER), &marker)?;
                fs::rename(&draft, &dir).map_err(io_error)?;
                sync_directory(&self.path)?;
            }
            Err(err) => return Err(io_error(err)),
            Ok(_) => {}
        }
        check_owner(&dir, &marker)?;
        Ok(dir)
    }

    fn worker_dir(&self, index: usize, initial: &str, create: bool) -> Result<PathBuf, String> {
        let root = self.workers_dir(create)?;
        let step = &self.steps[index];
        let dir = root.join(&step.id);
        let marker = self.worker_marker(Some(index))?;
        match fs::symlink_metadata(&dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                let draft = ephemeral_path(&root, "prepare-worker");
                fs::create_dir(&draft).map_err(io_error)?;
                for name in ["checkout", "build", "scratch"] {
                    fs::create_dir(draft.join(name)).map_err(io_error)?;
                }
                let path = draft.join("checkout").join(&step.source);
                fs::create_dir_all(path.parent().ok_or("missing projection root")?)
                    .map_err(io_error)?;
                publish(&path, initial)?;
                publish(&draft.join(OWNER), &marker)?;
                fs::rename(&draft, &dir).map_err(io_error)?;
                sync_directory(&root)?;
            }
            Err(err) => return Err(io_error(err)),
            Ok(_) => {}
        }
        check_owner(&dir, &marker)?;
        for name in ["checkout", "build", "scratch"] {
            ensure_directory(&dir.join(name), false)?;
        }
        Ok(dir)
    }

    pub(super) fn worker_snapshot(&self, index: usize) -> Result<String, String> {
        let original = self.snapshot(index)?;
        let dir = self.worker_dir(index, &original, true)?;
        let source = read_source(&dir.join("checkout"), &self.steps[index].source)?;
        if source != original {
            return Err("worker checkout differs from its approved snapshot".into());
        }
        Ok(source)
    }

    pub(super) fn show_workspace(&self, index: usize) -> Result<(), String> {
        let dir = self.worker_dir(index, "", false)?;
        println!("Worker workspace: {}", dir.display());
        println!("Checkout, build and scratch are local to this worker.");
        Ok(())
    }

    fn retirement_draft(&self, index: usize) -> Result<String, String> {
        if !self.integrated
            || self.jobs[index].phase != Phase::Done
            || self.jobs.iter().any(|job| job.phase != Phase::Done)
        {
            return Err("cleanup held: validation or dependent work is still pending".into());
        }
        let removed_scope = &self.steps[index];
        let original = self.snapshot(index)?;
        let dir = self.worker_dir(index, &original, false)?;
        check_layout(&dir, &removed_scope.source, &original)?;
        let result = if self.coding.is_some() {
            self.restore_edit_result(index)?
        } else {
            self.report(index)?
        };
        Ok(format!(
            "mrml-worker-retirement-preview-v1\nworker\t{}\nattempt\t{}\npath\t{}\nscope\t{}\nsource\t{}\nresult\t{}\npublication\tawaiting-verified-main\n",
            removed_scope.id,
            self.jobs[index].attempt,
            removed_scope.source,
            self.scope.display(),
            digest(&original),
            digest(&result),
        ))
    }
}

fn check_layout(dir: &Path, source: &str, original: &str) -> Result<(), String> {
    expect_entries(dir, &[OWNER, "checkout", "build", "scratch"])?;
    expect_entries(&dir.join("build"), &[])?;
    expect_entries(&dir.join("scratch"), &[])?;
    let checkout = dir.join("checkout");
    let mut within = checkout.clone();
    for part in source.split('/') {
        expect_entries(&within, &[part])?;
        within = within.join(part);
    }
    if read_source(&checkout, source)? != original {
        return Err("cleanup held: scoped checkout has unpublished edits".into());
    }
    Ok(())
}

fn check_owner(path: &Path, expected: &str) -> Result<(), String> {
    ensure_directory(path, false)?;
    if read_text(&path.join(OWNER), 512)? != expected {
        return Err("worker folder owner receipt does not match the session and scope".into());
    }
    Ok(())
}

fn expect_entries(path: &Path, expected: &[&str]) -> Result<(), String> {
    ensure_directory(path, false)?;
    let mut found = 0;
    for entry in fs::read_dir(path).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let metadata = fs::symlink_metadata(entry.path()).map_err(io_error)?;
        if super::redirected(&metadata)
            || !entry
                .file_name()
                .to_str()
                .is_some_and(|name| expected.contains(&name))
        {
            return Err("cleanup held: unexpected or redirected workspace content".into());
        }
        found += 1;
    }
    if found != expected.len() {
        return Err("cleanup held: incomplete workspace layout".into());
    }
    Ok(())
}

fn lock_retirement(base: &Path, session_path: &Path) -> Result<[fs::File; 3], String> {
    let runner = lock(
        &session_path.join("runner.lock"),
        "cleanup held: foreground runner active",
    )?;
    let session = lock(
        &session_path.join("session.lock"),
        "cleanup held: session active",
    )?;
    let integration = lock(
        &base.join("integration.lock"),
        "cleanup held: integration active",
    )?;
    Ok([runner, session, integration])
}

pub(super) fn check_retirement(base: &Path, session_path: &Path, step: &str) -> Result<(), String> {
    let _coordinator = lock_retirement(base, session_path)?;
    let session = Session::load(session_path.to_owned())?;
    let index = session.index(step)?;
    let draft = session.retirement_draft(index)?;
    let receipt = session_path.join(format!("{step}.retirement.tsv"));
    match fs::symlink_metadata(&receipt) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => publish(&receipt, &draft)?,
        Err(err) => return Err(io_error(err)),
        Ok(_) => {}
    }
    let copied = read_text(&receipt, 1024)?;
    let restored = Session::load(session_path.to_owned())?.retirement_draft(index)?;
    if copied != draft || restored != draft {
        return Err("cleanup held: retirement receipt failed restore verification".into());
    }
    println!(
        "Dry-run receipt: {} (SHA-256 {})",
        receipt.display(),
        digest(&copied)
    );
    println!("Cleanup held: verified publication to the authorized main branch is required.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{Backend, create, fake_review};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = ephemeral_path(Path::new("target"), "checkout-fixture");
            fs::create_dir_all(root.join("sessions")).unwrap();
            fs::write(root.join("README.md"), "# Guide\n").unwrap();
            let root = root.canonicalize().unwrap();
            create(
                &root,
                &root.join("sessions"),
                "review",
                "mrml-agent-plan-v1\none\t-\tREADME.md\tReview the heading.\n",
                Backend::Fake,
            )
            .unwrap();
            Self(root)
        }

        fn session(&self) -> Session {
            Session::load(self.0.join("sessions/review")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // This tree was created with a new test-only name.
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn restarts_reuse_one_workspace_and_only_a_readable_retirement_draft_is_written() {
        let fixture = Fixture::new();
        let mut session = fixture.session();
        assert!(session.retirement_draft(0).is_err());
        fn fail(_: super::super::Review) -> Result<String, String> {
            Err("Fixture interruption before report.".into())
        }
        session.resume(fail).unwrap();
        let worker = session.path.join("workers/one");
        let original_marker = read_text(&worker.join(OWNER), 512).unwrap();
        assert_eq!(session.jobs[0].phase, Phase::Failed);
        let mut reloaded = fixture.session();
        reloaded.jobs[0].retry().unwrap();
        reloaded.save().unwrap();
        reloaded.resume(fake_review).unwrap();
        assert_eq!(
            read_text(&worker.join(OWNER), 512).unwrap(),
            original_marker
        );
        assert_eq!(
            fs::read_dir(reloaded.path.join("workers")).unwrap().count(),
            2
        );
        let base = fixture.0.join("sessions");
        reloaded.integrate(&fixture.0, &base).unwrap();

        let lease = lock(&reloaded.path.join("runner.lock"), "fixture busy").unwrap();
        assert!(
            check_retirement(&base, &reloaded.path, "one")
                .unwrap_err()
                .contains("runner active")
        );
        drop(lease);
        let unexpected = worker.join("scratch/owner-output.md");
        fs::write(&unexpected, "Keep this output.").unwrap();
        assert!(
            check_retirement(&base, &reloaded.path, "one")
                .unwrap_err()
                .contains("unexpected")
        );
        assert_eq!(read_text(&unexpected, 64).unwrap(), "Keep this output.");
        fs::remove_file(unexpected).unwrap();

        let draft = reloaded.retirement_draft(0).unwrap();
        check_retirement(&base, &reloaded.path, "one").unwrap();
        let receipt = reloaded.path.join("one.retirement.tsv");
        assert_eq!(read_text(&receipt, 1024).unwrap(), draft);
        assert!(draft.contains("publication\tawaiting-verified-main"));
        assert!(worker.is_dir());
        fs::write(receipt, "Unrelated declaration.").unwrap();
        assert!(
            check_retirement(&base, &reloaded.path, "one")
                .unwrap_err()
                .contains("restore verification")
        );

        let source = worker.join("checkout/README.md");
        fs::write(source, "Modified projection.").unwrap();
        assert!(
            reloaded
                .retirement_draft(0)
                .unwrap_err()
                .contains("unpublished edits")
        );
        assert!(reloaded.worker_snapshot(0).is_err());
    }

    #[test]
    fn an_ordinary_preexisting_folder_is_never_adopted() {
        let fixture = Fixture::new();
        let session = fixture.session();
        let dir = session.path.join("workers");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("unrelated"), "Keep this file.").unwrap();
        assert!(session.worker_snapshot(0).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(
            read_text(&dir.join("unrelated"), 64).unwrap(),
            "Keep this file."
        );
    }
}
