//! Hosted coding workers and isolated edit previews.
#[path = "plan_edit_batches.rs"]
mod plan_batches;
use super::{
    MAX_SOURCE, Session, ephemeral_path, io_error, lock, publish, read_source, read_text,
    run_batch, sync_directory,
};
use crate::coordination::{self as schedule, LiteralEdit, Phase};
pub(super) use crate::edit_batch::Proposal;
use crate::edit_batch::{MAX_PROPOSAL, is_digest};
use crate::sha256::Sha256;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_CONTEXT: usize = 192;

pub(super) fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) struct Authority {
    edits: Vec<LiteralEdit>,
    source_digests: Vec<String>,
}

impl Authority {
    pub(super) fn create(
        path: &Path,
        plan: &str,
        edits: Vec<LiteralEdit>,
        source_digests: Vec<String>,
    ) -> Result<Self, String> {
        let plan_digest = digest(plan);
        let lines = source_digests.join("\n");
        publish(
            &path.join("edit-scope"),
            &format!("mrml-agent-edit-scope-v1\t{plan_digest}\n{lines}\n"),
        )?;
        Ok(Self {
            edits,
            source_digests,
        })
    }

    pub(super) fn load(path: &Path, plan: &str, edits: Vec<LiteralEdit>) -> Result<Self, String> {
        let scope = read_text(&path.join("edit-scope"), 128 + edits.len() * 65)?;
        let mut lines = scope.lines();
        let header = format!("mrml-agent-edit-scope-v1\t{}", digest(plan));
        if lines.next() != Some(header.as_str()) {
            return Err("edit plan differs from the recorded scope".into());
        }
        let source_digests: Vec<String> = lines.map(str::to_owned).collect();
        if source_digests.len() != edits.len() || !source_digests.iter().all(|sha| is_digest(sha)) {
            return Err("invalid edit scope record".into());
        }
        Ok(Self {
            edits,
            source_digests,
        })
    }
}

#[derive(Clone)]
struct Context {
    baseline: String,
    offset: usize,
}

impl Context {
    fn parse(text: &str) -> Result<Self, String> {
        let fields: Vec<_> = text
            .strip_suffix('\n')
            .unwrap_or(text)
            .split('\t')
            .take(4)
            .collect();
        let &["mrml-agent-edit-context-v1", baseline, offset] = fields.as_slice() else {
            return Err("invalid suspended worker context".into());
        };
        if !is_digest(baseline) {
            return Err("invalid worker baseline digest".into());
        }
        Ok(Self {
            baseline: baseline.into(),
            offset: offset.parse().map_err(|_| "invalid worker byte offset")?,
        })
    }

    fn encode(&self) -> String {
        format!(
            "mrml-agent-edit-context-v1\t{}\t{}\n",
            self.baseline, self.offset
        )
    }
}

struct Task {
    id: String,
    path: String,
    attempt: u8,
    baseline: String,
    expected: String,
    replacement: String,
    context: Option<Context>,
}

pub(super) struct Prepared {
    task: Task,
    context: Context,
    resumed: bool,
}

fn unique_offset(text: &str, expected: &str) -> Result<usize, String> {
    let first = text
        .find(expected)
        .ok_or("expected literal is absent from this baseline")?;
    let next = first
        + expected
            .chars()
            .next()
            .ok_or("empty expected literal")?
            .len_utf8();
    if text[next..].contains(expected) {
        return Err("expected literal occurs more than once in this baseline".into());
    }
    Ok(first)
}

fn prepare(mut task: Task) -> Result<Prepared, String> {
    let baseline = digest(&task.baseline);
    let offset = unique_offset(&task.baseline, &task.expected)?;
    let resumed = match task.context.take() {
        Some(previous) if previous.baseline == baseline && previous.offset == offset => true,
        Some(_) => return Err("saved worker context differs from this baseline".into()),
        None => false,
    };
    Ok(Prepared {
        task,
        context: Context { baseline, offset },
        resumed,
    })
}

pub(super) fn propose(prepared: &Prepared) -> Result<Proposal, String> {
    let task = &prepared.task;
    Ok(Proposal {
        id: task.id.clone(),
        path: task.path.clone(),
        attempt: task.attempt,
        baseline: prepared.context.baseline.clone(),
        offset: prepared.context.offset,
        expected: task.expected.clone(),
        replacement: task.replacement.clone(),
    })
}

impl Session {
    fn authority(&self) -> Result<&Authority, String> {
        self.coding
            .as_ref()
            .ok_or_else(|| "expected a local-edits session".into())
    }

    fn original(&self, index: usize) -> Result<String, String> {
        let snapshot = self.snapshot(index)?;
        if digest(&snapshot) != self.authority()?.source_digests[index] {
            return Err("source snapshot differs from the recorded scope".into());
        }
        Ok(snapshot)
    }

    fn attempt_path(&self, index: usize, attempt: u8, extension: &str) -> PathBuf {
        self.path
            .join(format!("{}-{attempt}.{extension}", self.steps[index].id))
    }

    fn saved_proposal(&self, index: usize) -> Result<Proposal, String> {
        let job = self.jobs[index];
        if job.phase != Phase::Done {
            return Err("step has no completed edit proposal".into());
        }
        Proposal::parse(&read_text(
            &self.attempt_path(index, job.attempt, "edit"),
            MAX_PROPOSAL,
        )?)
        .map_err(str::to_owned)
    }

    fn apply_proposal(
        &self,
        index: usize,
        proposal: &Proposal,
        mut source: String,
    ) -> Result<String, String> {
        let step = &self.steps[index];
        let edit = &self.authority()?.edits[index];
        if proposal.id != step.id
            || proposal.path != step.source
            || proposal.attempt != self.jobs[index].attempt
            || proposal.expected != edit.expected
            || proposal.replacement != edit.replacement
            || proposal.baseline != digest(&source)
            || proposal.offset != unique_offset(&source, &edit.expected)?
        {
            return Err("worker result differs from the authorized edit or its baseline".into());
        }
        let output_bytes = source.len() - edit.expected.len() + edit.replacement.len();
        if output_bytes > MAX_SOURCE {
            return Err("proposed file exceeds the 128 KiB source limit".into());
        }
        source.replace_range(
            proposal.offset..proposal.offset + edit.expected.len(),
            &edit.replacement,
        );
        Ok(source)
    }

    fn baseline(&self, index: usize) -> Result<String, String> {
        self.effective_baseline(index, self.original(index)?)
    }

    fn effective_baseline(&self, index: usize, mut source: String) -> Result<String, String> {
        let authority = self.authority()?;
        let mut previous = authority.edits[index].previous;
        let mut chain = Vec::new();
        while let Some(parent) = previous {
            chain.push(parent);
            previous = authority.edits[parent].previous;
        }
        for predecessor in chain.into_iter().rev() {
            source =
                self.apply_proposal(predecessor, &self.saved_proposal(predecessor)?, source)?;
        }
        Ok(source)
    }

    fn previous_context(&self, index: usize, attempt: u8) -> Result<Option<Context>, String> {
        for previous in (1..attempt).rev() {
            let path = self.attempt_path(index, previous, "context");
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(error)),
                Ok(_) => return Context::parse(&read_text(&path, MAX_CONTEXT)?).map(Some),
            }
        }
        Ok(None)
    }

    fn edit_task(&self, index: usize) -> Result<Task, String> {
        self.task_for_attempt(index, self.jobs[index].attempt)
    }

    pub(super) fn restore_edit_result(&self, index: usize) -> Result<String, String> {
        self.restore_edit(index).map(|(proposal, _)| proposal)
    }

    pub(super) fn restore_edit(&self, index: usize) -> Result<(String, String), String> {
        let proposal = self.saved_proposal(index)?;
        let revised = self.apply_proposal(index, &proposal, self.baseline(index)?)?;
        Ok((proposal.encode(), revised))
    }

    fn task_for_attempt(&self, index: usize, attempt: u8) -> Result<Task, String> {
        let initial = self.worker_snapshot(index)?;
        if digest(&initial) != self.authority()?.source_digests[index] {
            return Err("worker checkout differs from the recorded edit scope".into());
        }
        let step = &self.steps[index];
        let context = self.previous_context(index, attempt)?;
        let edit = &self.authority()?.edits[index];
        Ok(Task {
            id: step.id.clone(),
            path: step.source.clone(),
            attempt,
            baseline: self.effective_baseline(index, initial)?,
            expected: edit.expected.clone(),
            replacement: edit.replacement.clone(),
            context,
        })
    }

    pub(super) fn resume_edits(
        &mut self,
        worker: impl Fn(&Prepared) -> Result<Proposal, String> + Sync,
    ) -> Result<(), String> {
        self.mark_interrupted()?;
        while self.edit_wave(&worker, self.parallelism())? != 0 {}
        Ok(())
    }

    pub(super) fn edit_wave(
        &mut self,
        worker: impl Fn(&Prepared) -> Result<Proposal, String> + Sync,
        slots: usize,
    ) -> Result<usize, String> {
        let batch = self.ready_jobs(slots);
        let count = batch.len();
        if batch.is_empty() {
            return Ok(0);
        }
        for &index in &batch {
            self.jobs[index].start(Phase::Running)?;
        }
        self.save()?;
        let tasks = batch.iter().map(|&index| self.edit_task(index)).collect();
        let prepared = run_batch(tasks, |task| prepare(task?));
        let mut work = Vec::new();
        let mut indices = Vec::new();
        for (index, result) in batch.into_iter().zip(prepared) {
            let prepared = match result {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.fail_edit(index, &error)?;
                    continue;
                }
            };
            let checkpoint = self.attempt_path(index, prepared.task.attempt, "context");
            publish(&checkpoint, &prepared.context.encode())?;
            if prepared.resumed {
                println!("{}: restored the recorded worker context", prepared.task.id);
            }
            indices.push(index);
            work.push(prepared);
        }
        let results = run_batch(work, |prepared| {
            let proposal = worker(&prepared)?;
            Ok((proposal, prepared.task.baseline))
        });
        for (index, result) in indices.into_iter().zip(results) {
            match result.and_then(|(proposal, baseline)| {
                self.apply_proposal(index, &proposal, baseline)?;
                Ok(proposal)
            }) {
                Ok(proposal) => {
                    let path = self.attempt_path(index, proposal.attempt, "edit");
                    publish(&path, &proposal.encode())?;
                    self.jobs[index].phase = Phase::Done;
                    self.save()?;
                }
                Err(error) => self.fail_edit(index, &error)?,
            }
        }
        Ok(count)
    }

    fn fail_edit(&mut self, index: usize, error: &str) -> Result<(), String> {
        self.record_blocker(index, error)?;
        self.jobs[index].phase = Phase::Failed;
        self.save()?;
        // Worker failures are data. Do not render uncontrolled diagnostic text.
        let error =
            super::normalize_report(error).unwrap_or_else(|_| "invalid worker error".into());
        println!("{}: {error}", self.steps[index].id);
        Ok(())
    }

    pub(super) fn show_edit(&self, index: usize) -> Result<(), String> {
        let proposal = self.saved_proposal(index)?;
        self.apply_proposal(index, &proposal, self.baseline(index)?)?;
        println!(
            "{} [{}] attempt {}",
            proposal.id, proposal.path, proposal.attempt
        );
        println!("Baseline {} at byte {}", proposal.baseline, proposal.offset);
        println!("- {}\n+ {}", proposal.expected, proposal.replacement);
        Ok(())
    }

    fn candidate(&self, root: &Path) -> Result<Vec<Candidate>, String> {
        let authority = self.authority()?;
        if self.jobs.iter().any(|job| job.phase != Phase::Done) {
            return Err("edit validation requires every step to be completed".into());
        }
        let mut files = Vec::new();
        for (index, step) in self.steps.iter().enumerate() {
            let original = self.original(index)?;
            if read_source(root, &step.source)? != original {
                return Err(format!("edit baseline changed: {}", step.source));
            }
            if authority
                .edits
                .iter()
                .any(|edit| edit.previous == Some(index))
            {
                continue;
            }
            let proposal = self.saved_proposal(index)?;
            let revised = self.apply_proposal(index, &proposal, self.baseline(index)?)?;
            files.push(Candidate {
                path: step.source.clone(),
                original,
                revised,
            });
        }
        files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }

    fn edit_gate(&mut self, root: &Path) -> Result<Vec<Candidate>, String> {
        match self.candidate(root) {
            Ok(files) => Ok(files),
            Err(error) => {
                if self.integrated {
                    self.integrated = false;
                    self.save()?;
                }
                Err(error)
            }
        }
    }

    pub(super) fn validate_edits(&mut self, root: &Path, base: &Path) -> Result<(), String> {
        let _gate = lock(
            &base.join("integration.lock"),
            "another integration validation is active",
        )?;
        let files = self.edit_gate(root)?;
        self.integrated = true;
        self.save()?;
        println!(
            "Validated {} scoped files against the recorded baseline.",
            files.len()
        );
        Ok(())
    }

    pub(super) fn preview_edits(&mut self, root: &Path, base: &Path) -> Result<(), String> {
        let _gate = lock(
            &base.join("integration.lock"),
            "another integration validation is active",
        )?;
        let files = self.edit_gate(root)?;
        let (output, digest) = self.publish_preview(&files, false)?;
        let location = output
            .strip_prefix(root)
            .map_err(|_| "preview is outside the workspace")?;
        println!(
            "Preview directory (checkout-relative): {}",
            location.display()
        );
        println!("Batch SHA-256: {digest}");
        println!("Compare the copies under baseline/ and proposed/.");
        Ok(())
    }

    pub(super) fn repair_preview(&mut self, root: &Path, base: &Path) -> Result<(), String> {
        let _gate = lock(
            &base.join("integration.lock"),
            "another integration validation is active",
        )?;
        let files = self.edit_gate(root)?;
        let (output, digest) = self.publish_preview(&files, true)?;
        println!(
            "Isolated runner preview {} verified ({digest}).",
            output.display()
        );
        Ok(())
    }

    fn publish_preview(
        &self,
        files: &[Candidate],
        stable: bool,
    ) -> Result<(PathBuf, String), String> {
        let mut receipt = String::from("mrml-agent-edit-preview-v1\n");
        for file in files {
            writeln!(
                receipt,
                "{}\t{}\t{}",
                file.path,
                digest(&file.original),
                digest(&file.revised)
            )
            .unwrap();
        }
        let hash = digest(&receipt);
        let output = if stable {
            self.path.join(format!("runner-preview-{hash}"))
        } else {
            ephemeral_path(&self.path, "preview")
        };
        match fs::symlink_metadata(&output) {
            Ok(_) if stable => {
                super::ensure_directory(&output, false)?;
                if read_text(&output.join("review.tsv"), super::MAX_STATE)? != receipt {
                    return Err(
                        "existing runner preview receipt differs; inspect it before retry".into(),
                    );
                }
                for file in files {
                    for (directory, contents) in
                        [("baseline", &file.original), ("proposed", &file.revised)]
                    {
                        let root = output.join(directory);
                        super::ensure_directory(&root, false)?;
                        if read_source(&root, &file.path)? != *contents {
                            return Err("existing runner preview contents differ; inspect them before retry".into());
                        }
                    }
                }
                return Ok((output, hash));
            }
            Ok(_) => return Err("preview directory already exists".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(error)),
        }
        let draft = ephemeral_path(&self.path, "prepare-preview");
        fs::create_dir(&draft).map_err(io_error)?;
        for file in files {
            for (directory, content) in [("baseline", &file.original), ("proposed", &file.revised)]
            {
                let path = draft.join(directory).join(&file.path);
                fs::create_dir_all(path.parent().ok_or("missing preview directory")?)
                    .map_err(io_error)?;
                publish(&path, content)?;
            }
        }
        publish(&draft.join("review.tsv"), &receipt)?;
        fs::rename(draft, &output).map_err(io_error)?;
        sync_directory(&self.path)?;
        Ok((output, hash))
    }
}

struct Candidate {
    path: String,
    original: String,
    revised: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const EDITS: &str = concat!(
        "mrml-agent-edit-plan-v1\n",
        "first\t-\tdocs/BUILD.md\tRun the tool.\tRun the MRML tool.\n",
        "independent\t-\tREADME.md\tThe guide is below.\tSee the build guide.\n",
        "follow\t-\tdocs/BUILD.md\tRun the MRML tool.\tRun the MRML build tool.\n",
    );

    struct Fixture {
        root: PathBuf,
        base: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = ephemeral_path(Path::new("target"), "coding-fixture");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::write(root.join("docs/BUILD.md"), "# Builds\n\nRun the tool.\n").unwrap();
            fs::write(root.join("README.md"), "# MRML\n\nThe guide is below.\n").unwrap();
            let root = root.canonicalize().unwrap();
            let base = root.join("sessions");
            fs::create_dir(&base).unwrap();
            Self { root, base }
        }

        fn session(&self, plan: &str) -> Session {
            super::super::create(
                &self.root,
                &self.base,
                "work",
                plan,
                super::super::Backend::LocalEdits,
            )
            .unwrap();
            Session::load(self.base.join("work")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn independent_workers_overlap_and_colliding_path_builds_on_prior_proposal() {
        let fixture = Fixture::new();
        let mut session = fixture.session(EDITS);
        let started = AtomicUsize::new(0);
        session
            .resume_edits(|task| {
                if task.task.id == "follow" {
                    assert!(task.task.baseline.contains("Run the MRML tool."));
                    assert_eq!(started.load(Ordering::SeqCst), 2);
                } else {
                    started.fetch_add(1, Ordering::SeqCst);
                    let deadline = Instant::now() + Duration::from_secs(4);
                    while started.load(Ordering::SeqCst) != 2 {
                        if Instant::now() >= deadline {
                            return Err(
                                "independent worker did not start alongside its peer".into()
                            );
                        }
                        std::thread::yield_now();
                    }
                }
                propose(task)
            })
            .unwrap();
        assert!(session.jobs.iter().all(|job| job.phase == Phase::Done));
        session.preview_edits(&fixture.root, &fixture.base).unwrap();
        let preview = fs::read_dir(&session.path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".preview-")
            })
            .unwrap();
        assert_eq!(
            fs::read_to_string(preview.join("proposed/docs/BUILD.md")).unwrap(),
            "# Builds\n\nRun the MRML build tool.\n",
        );
        assert_eq!(
            fs::read_to_string(preview.join("baseline/docs/BUILD.md")).unwrap(),
            fs::read_to_string(fixture.root.join("docs/BUILD.md")).unwrap(),
        );
        assert_eq!(
            fs::read_to_string(preview.join("proposed/README.md")).unwrap(),
            "# MRML\n\nSee the build guide.\n",
        );
        session
            .validate_edits(&fixture.root, &fixture.base)
            .unwrap();
        fs::write(fixture.root.join("README.md"), "# Changed elsewhere\n").unwrap();
        assert!(
            session
                .preview_edits(&fixture.root, &fixture.base)
                .unwrap_err()
                .contains("baseline changed")
        );
        assert!(!session.integrated);
    }

    #[test]
    fn interrupted_worker_restores_its_checkpoint_only_after_explicit_retry() {
        let fixture = Fixture::new();
        let mut session = fixture.session(concat!(
            "mrml-agent-edit-plan-v1\n",
            "edit\t-\tdocs/BUILD.md\tRun the tool.\tRun the MRML tool.\n",
        ));
        session.jobs[0].start(Phase::Running).unwrap();
        session.save().unwrap();
        let prepared = prepare(session.edit_task(0).unwrap()).unwrap();
        publish(
            &session.attempt_path(0, 1, "context"),
            &prepared.context.encode(),
        )
        .unwrap();

        let mut reopened = Session::load(session.path).unwrap();
        reopened
            .resume_edits(|_| panic!("interrupted work must await retry"))
            .unwrap();
        assert_eq!(reopened.jobs[0].phase, Phase::Interrupted);
        reopened.jobs[0].retry().unwrap();
        reopened.save().unwrap();
        reopened
            .resume_edits(|prepared| {
                assert!(prepared.resumed);
                assert_eq!(prepared.task.attempt, 2);
                propose(prepared)
            })
            .unwrap();
        assert_eq!(reopened.jobs[0].phase, Phase::Done);
        assert_eq!(reopened.saved_proposal(0).unwrap().attempt, 2);
    }

    #[test]
    fn invalid_worker_result_and_stale_collision_leave_no_preview() {
        let fixture = Fixture::new();
        let mut session = fixture.session(concat!(
            "mrml-agent-edit-plan-v1\n",
            "first\t-\tdocs/BUILD.md\tRun the tool.\tRun the MRML tool.\n",
            "stale\t-\tdocs/BUILD.md\tRun the tool.\tRun the build.\n",
            "untrusted\t-\tREADME.md\tThe guide is below.\tSee the guide.\n",
        ));
        session
            .resume_edits(|prepared| {
                let mut result = propose(prepared)?;
                if result.id == "untrusted" {
                    result.path = "docs/BUILD.md".into();
                }
                Ok(result)
            })
            .unwrap();
        assert_eq!(session.jobs[0].phase, Phase::Done);
        assert_eq!(session.jobs[1].phase, Phase::Failed);
        assert_eq!(session.jobs[2].phase, Phase::Failed);
        assert!(session.preview_edits(&fixture.root, &fixture.base).is_err());
        assert!(!session.attempt_path(2, 1, "edit").exists());
        assert!(unique_offset("aaa", "aa").is_err());
    }

    #[test]
    fn changed_plan_snapshot_or_proposal_is_rejected() {
        let fixture = Fixture::new();
        let mut session = fixture.session(EDITS);
        session.resume_edits(propose).unwrap();
        let path = session.attempt_path(1, 1, "edit");
        let actual = fs::read_to_string(&path).unwrap();
        fs::write(
            &path,
            actual.replace("See the build guide.", "Visit elsewhere."),
        )
        .unwrap();
        assert!(
            session
                .validate_edits(&fixture.root, &fixture.base)
                .is_err()
        );
        fs::write(&path, actual).unwrap();
        fs::write(session.path.join("independent.source"), "tampered").unwrap();
        assert!(
            session
                .validate_edits(&fixture.root, &fixture.base)
                .is_err()
        );
        fs::write(
            session.path.join("plan.tsv"),
            EDITS.replace("build guide", "readme"),
        )
        .unwrap();
        assert!(Session::load(session.path).is_err());
    }
}
