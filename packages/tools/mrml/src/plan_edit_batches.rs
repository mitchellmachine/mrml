//! Prepare and import plan edit batches while keeping submission out of the coordinator.
use super::{
    Session, digest, ephemeral_path, io_error, prepare, propose, publish, read_source, read_text,
    schedule, sync_directory,
};
use crate::agent_cli::{Backend, Reservation, ensure_directory};
use crate::coordination::Phase;
use crate::edit_batch::{
    Batch, DESTINATION, MAX_RECEIPT, MAX_REQUESTS, Request, valid_model, valid_profile,
};
use std::fs;
use std::path::{Path, PathBuf};

impl Session {
    fn session_id(&self) -> Result<&str, String> {
        self.path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| schedule::valid_id(name))
            .ok_or_else(|| "invalid plan edit session ID".into())
    }

    fn plan_reservation(&self, digest: &str) -> Result<&Reservation, String> {
        if self.backend != Backend::PlanEdits {
            return Err("expected a plan-edits session".into());
        }
        self.reservations
            .iter()
            .find(|reservation| reservation.digest == digest)
            .ok_or_else(|| "report does not match an active edit batch".into())
    }

    fn batch_path(&self, digest: &str) -> PathBuf {
        self.path.join(format!("batch-{digest}"))
    }

    fn verify_live_baseline(&self, root: &Path, index: usize) -> Result<(), String> {
        let source = &self.steps[index].source;
        if read_source(root, source)? != self.original(index)? {
            return Err(format!("edit baseline changed: {source}"));
        }
        Ok(())
    }

    pub(in crate::agent_cli) fn prepare_plan_batch(
        &mut self,
        root: &Path,
        profile: &str,
        model: &str,
        count: usize,
    ) -> Result<(), String> {
        if self.backend != Backend::PlanEdits {
            return Err("expected a plan-edits session".into());
        }
        if !valid_profile(profile) || !valid_model(model) || !(1..=MAX_REQUESTS).contains(&count) {
            return Err("expected a profile, a model slug and a request limit from 1 to 4".into());
        }
        self.scope.verify_revision(root)?;
        let indices = self.ready_jobs(count);
        if indices.is_empty() {
            return Err("no edits are ready for a plan batch".into());
        }

        let draft = ephemeral_path(&self.path, "prepare-batch");
        let nonce = draft
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('.'))
            .ok_or("invalid batch ID")?;
        let mut next_jobs = self.jobs.clone();
        let mut requests = Vec::new();
        let mut sources = Vec::new();
        for &index in &indices {
            self.verify_live_baseline(root, index)?;
            next_jobs[index].start(Phase::AwaitingReport)?;
            let task = self.task_for_attempt(index, next_jobs[index].attempt)?;
            let prepared =
                prepare(task).map_err(|error| format!("{}: {error}", self.steps[index].id))?;
            let proposal = propose(&prepared)?;
            requests.push(Request {
                bytes: prepared.task.baseline.len(),
                proposal,
            });
            sources.push(prepared.task.baseline);
        }
        let batch = Batch {
            session: self.session_id()?.into(),
            nonce: nonce.into(),
            profile: profile.into(),
            model: model.into(),
            policy: Some(self.scope.policy),
            requests,
        };
        let manifest = batch.encode();
        Batch::parse(&manifest)?;

        fs::create_dir(&draft).map_err(io_error)?;
        for (slot, source) in sources.iter().enumerate() {
            publish(&draft.join(format!("{slot}.source")), source)?;
        }
        publish(&draft.join("batch.tsv"), &manifest)?;
        let manifest_digest = digest(&manifest);
        let path = self.batch_path(&manifest_digest);
        fs::rename(draft, &path).map_err(io_error)?;
        sync_directory(&self.path)?;
        // Publish the active digest and every reservation in one atomic state revision.
        self.jobs = next_jobs;
        self.reservations.push(Reservation {
            digest: manifest_digest.clone(),
            steps: indices,
        });
        self.save()?;

        println!(
            "Prepared {} request drafts for profile {profile}, model {model}, destination {DESTINATION}.",
            batch.requests.len()
        );
        println!(
            "Batch directory (checkout-relative): {}",
            path.strip_prefix(root)
                .map_err(|_| "batch is outside the checkout")?
                .display()
        );
        println!("Batch SHA-256: {manifest_digest}");
        for request in &batch.requests {
            println!(
                "{} [{}] attempt {}, {} source bytes",
                request.proposal.id, request.proposal.path, request.proposal.attempt, request.bytes
            );
            println!(
                "- {}\n+ {}",
                request.proposal.expected, request.proposal.replacement
            );
        }
        Ok(())
    }

    pub(in crate::agent_cli) fn record_plan_batch(
        &mut self,
        root: &Path,
        receipt: &Path,
    ) -> Result<(), String> {
        self.scope.verify_revision(root)?;
        let report = read_text(receipt, MAX_RECEIPT)?;
        let active = Batch::report_digest(&report)?;
        let reserved = self.plan_reservation(active)?.steps.clone();
        let directory = self.batch_path(active);
        ensure_directory(&directory, false)?;
        let manifest = read_text(&directory.join("batch.tsv"), MAX_RECEIPT)?;
        if digest(&manifest) != active {
            return Err("active batch manifest changed".into());
        }
        let batch = Batch::parse(&manifest)?;
        if batch.session != self.session_id()? || reserved.len() != batch.requests.len() {
            return Err("active batch does not match the reserved steps".into());
        }
        let results = batch.read_report(active, &report)?;

        let mut validated = Vec::new();
        for (slot, result) in results.iter().enumerate() {
            let index = self.index(&result.id)?;
            if reserved[slot] != index || !self.jobs[index].accepts_report(result.attempt) {
                return Err("batch report does not match an active attempt".into());
            }
            self.verify_live_baseline(root, index)?;
            let baseline = self.baseline(index)?;
            let saved_source =
                read_text(&directory.join(format!("{slot}.source")), super::MAX_SOURCE)?;
            if baseline != saved_source || batch.requests[slot].bytes != baseline.len() {
                return Err("reserved source differs from the recorded baseline".into());
            }
            self.apply_proposal(index, result, baseline)?;
            validated.push(index);
        }
        for (&index, result) in validated.iter().zip(&results) {
            publish(
                &self.attempt_path(index, result.attempt, "edit"),
                &result.encode(),
            )?;
        }
        for index in validated {
            self.jobs[index].phase = Phase::Done;
        }
        self.reservations
            .retain(|reservation| reservation.digest != active);
        self.save()?;
        println!(
            "Recorded {} typed fixture edits from batch {active}.",
            results.len()
        );
        Ok(())
    }

    pub(in crate::agent_cli) fn abandon_plan_batch(&mut self, digest: &str) -> Result<(), String> {
        let steps = self.plan_reservation(digest)?.steps.clone();
        for index in steps {
            self.jobs[index].phase = Phase::Interrupted;
        }
        self.reservations
            .retain(|reservation| reservation.digest != digest);
        self.save()?;
        println!("Batch abandoned. Use retry explicitly to rearm its steps.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{create, read_text};

    const PLAN: &str = concat!(
        "mrml-agent-edit-plan-v1\n",
        "one\t-\tREADME.md\tOld readme.\tNew readme.\n",
        "two\t-\tdocs/BUILD.md\tOld guide.\tNew guide.\n",
        "follow\t-\tREADME.md\tNew readme.\tUpdated readme.\n",
    );

    struct Fixture {
        root: PathBuf,
        session: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = ephemeral_path(Path::new("target"), "plan-edit-fixture");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::create_dir(root.join("sessions")).unwrap();
            fs::write(root.join("README.md"), "Old readme.\n").unwrap();
            fs::write(root.join("docs/BUILD.md"), "Old guide.\n").unwrap();
            let root = root.canonicalize().unwrap();
            let base = root.join("sessions");
            create(&root, &base, "review", PLAN, Backend::PlanEdits).unwrap();
            Self {
                root,
                session: base.join("review"),
            }
        }

        fn open(&self) -> Session {
            Session::load(self.session.clone()).unwrap()
        }

        fn batch(&self, receipt: &str) -> Batch {
            let input = read_text(
                &self.session.join(format!("batch-{receipt}/batch.tsv")),
                MAX_RECEIPT,
            )
            .unwrap();
            assert_eq!(digest(&input), receipt);
            Batch::parse(&input).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn waiting_batch_does_not_block_independent_approval_and_import() {
        let fixture = Fixture::new();
        fixture
            .open()
            .prepare_plan_batch(&fixture.root, "personal", "model", 1)
            .unwrap();
        let mut session = fixture.open();
        let first = session.reservations[0].digest.clone();
        assert_eq!(session.ready_jobs(16), vec![1]);
        session
            .prepare_plan_batch(&fixture.root, "personal", "model", 1)
            .unwrap();

        let mut session = fixture.open();
        let second = session.reservations[1].digest.clone();
        assert_ne!(first, second);
        let batch = fixture.batch(&second);
        let receipt = fixture.root.join("independent.tsv");
        fs::write(
            &receipt,
            batch
                .report(&second, &[batch.requests[0].proposal.clone()])
                .unwrap(),
        )
        .unwrap();
        session.record_plan_batch(&fixture.root, &receipt).unwrap();
        assert!(session.record_plan_batch(&fixture.root, &receipt).is_err());

        let session = fixture.open();
        assert_eq!(session.reservations[0].digest, first);
        assert_eq!(session.reservations.len(), 1);
        assert_eq!(session.jobs[0].phase, Phase::AwaitingReport);
        assert_eq!(session.jobs[1].phase, Phase::Done);
        assert_eq!(session.jobs[2].phase, Phase::Queued);
    }

    #[test]
    fn batch_import_requires_every_matching_report_and_survives_restarts() {
        let fixture = Fixture::new();
        let mut session = fixture.open();
        assert!(
            session
                .prepare_plan_batch(&fixture.root, "personal", "model", 5)
                .is_err()
        );
        session
            .prepare_plan_batch(&fixture.root, "personal", "model", 4)
            .unwrap();
        let active = session.reservations[0].digest.clone();
        let batch = fixture.batch(&active);
        assert_eq!(batch.requests.len(), 2);
        assert_eq!(
            batch
                .requests
                .iter()
                .map(|r| r.proposal.id.as_str())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );

        let mut session = fixture.open();
        assert!(
            session
                .prepare_plan_batch(&fixture.root, "personal", "model", 1)
                .is_err()
        );
        let mut proposals: Vec<_> = batch.requests.iter().map(|r| r.proposal.clone()).collect();
        let receipt = fixture.root.join("report.tsv");
        let report = batch.report(&active, &proposals).unwrap();
        let missing = report[..report.rmatch_indices('\n').nth(1).unwrap().0 + 1].to_owned();
        fs::write(&receipt, missing).unwrap();
        assert!(session.record_plan_batch(&fixture.root, &receipt).is_err());
        proposals[1].offset += 1;
        assert!(batch.report(&active, &proposals).is_err());
        fs::write(&receipt, report.replace("New guide.", "Wrong edit.")).unwrap();
        assert!(session.record_plan_batch(&fixture.root, &receipt).is_err());
        assert!(!session.attempt_path(0, 1, "edit").exists());

        fs::write(&receipt, report).unwrap();
        session.record_plan_batch(&fixture.root, &receipt).unwrap();
        assert!(
            fixture
                .open()
                .record_plan_batch(&fixture.root, &receipt)
                .is_err()
        );
        let mut session = fixture.open();
        session
            .prepare_plan_batch(&fixture.root, "personal", "model", 1)
            .unwrap();
        let next = &session.reservations[0].digest;
        assert_ne!(&active, next);
        let batch = fixture.batch(next);
        assert_eq!(batch.requests[0].proposal.baseline, digest("New readme.\n"));
        fs::write(
            &receipt,
            batch
                .report(next, &[batch.requests[0].proposal.clone()])
                .unwrap(),
        )
        .unwrap();
        session.record_plan_batch(&fixture.root, &receipt).unwrap();
        let candidate = session.candidate(&fixture.root).unwrap();
        assert_eq!(
            candidate
                .iter()
                .find(|file| file.path == "README.md")
                .unwrap()
                .revised,
            "Updated readme.\n"
        );
    }

    #[test]
    fn abandoned_or_drifted_batch_requires_an_explicit_rearm() {
        let fixture = Fixture::new();
        let mut session = fixture.open();
        session
            .prepare_plan_batch(&fixture.root, "personal", "model", 1)
            .unwrap();
        let old = session.reservations[0].digest.clone();
        let batch = fixture.batch(&old);
        let receipt = fixture.root.join("report.tsv");
        fs::write(
            &receipt,
            batch
                .report(&old, &[batch.requests[0].proposal.clone()])
                .unwrap(),
        )
        .unwrap();
        fs::write(fixture.root.join("README.md"), "Moved.\n").unwrap();
        assert!(session.record_plan_batch(&fixture.root, &receipt).is_err());
        assert_eq!(session.jobs[0].phase, Phase::AwaitingReport);
        assert!(session.abandon_plan_batch(&digest("different")).is_err());
        session.abandon_plan_batch(&old).unwrap();
        fs::write(fixture.root.join("README.md"), "Old readme.\n").unwrap();
        let mut reopened = fixture.open();
        assert_eq!(reopened.jobs[0].phase, Phase::Interrupted);
        reopened.jobs[0].retry().unwrap();
        reopened.save().unwrap();
        reopened
            .prepare_plan_batch(&fixture.root, "personal", "model", 1)
            .unwrap();
        assert_ne!(reopened.reservations[0].digest, old);
        assert!(reopened.record_plan_batch(&fixture.root, &receipt).is_err());
        assert_eq!(reopened.jobs[0].attempt, 2);
    }
}
