//! Durable coordinator activity and an attempt-scoped steering mailbox.
use super::{Backend, Job, Phase, Session, Step, lock, normalize_report, publish, read_text};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EVENTS_PER_JOB: usize = 1 + super::schedule::MAX_ATTEMPTS as usize * 3;
const MAX_NOTE: usize = 512;
const VERSION: &str = "mrml-agent-activity-v1";

#[derive(Debug)]
struct Activity {
    index: usize,
    attempt: u8,
    phase: Phase,
    at: u64,
    steered: bool,
}

#[derive(Default)]
pub(super) struct Timeline {
    events: Vec<Activity>,
    deliveries: BTreeSet<(usize, u8)>,
    latest: Vec<Option<usize>>,
}

fn terminal(phase: Phase) -> bool {
    matches!(phase, Phase::Done | Phase::Failed | Phase::Interrupted)
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Timeline {
    pub(super) fn read<'a>(
        mut lines: impl Iterator<Item = &'a str>,
        steps: &[Step],
        jobs: &[Job],
    ) -> Result<Self, String> {
        let mut timeline = Self::default();
        match lines.next() {
            None => {
                // An older session has only its current observations.
                timeline.capture(jobs, 0)?;
                return Ok(timeline);
            }
            Some(VERSION) => {}
            _ => return Err("invalid coordinator activity format".into()),
        }
        timeline.latest.resize(jobs.len(), None);
        let indices: BTreeMap<_, _> = steps
            .iter()
            .enumerate()
            .map(|(index, step)| (step.id.as_str(), index))
            .collect();
        let mut handoffs = BTreeSet::new();
        for line in lines {
            if timeline.events.len() >= EVENTS_PER_JOB * jobs.len() {
                return Err("too many coordinator activity events".into());
            }
            let fields: Vec<_> = line.split('\t').take(6).collect();
            let &[id, attempt, phase, at, steered] = fields.as_slice() else {
                return Err("invalid activity entry".into());
            };
            let index = *indices.get(id).ok_or("unknown activity worker")?;
            let attempt = attempt
                .parse::<u8>()
                .map_err(|_| "invalid activity attempt")?;
            let phase = Phase::parse(phase).ok_or("invalid activity phase")?;
            let at = at
                .parse::<u64>()
                .map_err(|_| "invalid activity timestamp")?;
            let steered = match steered {
                "-" => false,
                "steered" if matches!(phase, Phase::Running | Phase::AwaitingReport) => true,
                _ => return Err("invalid steering delivery indicator".into()),
            };
            if attempt > jobs[index].attempt
                || (attempt == 0 && phase != Phase::Queued)
                || (terminal(phase) && !handoffs.insert((index, attempt)))
                || timeline.last(index).is_some_and(|event| {
                    event.attempt > attempt || (event.attempt == attempt && event.phase == phase)
                })
            {
                return Err("inconsistent activity sequence".into());
            }
            timeline.push(Activity {
                index,
                attempt,
                phase,
                at,
                steered,
            });
        }
        if jobs.iter().enumerate().any(|(index, job)| {
            timeline
                .last(index)
                .is_none_or(|event| event.attempt != job.attempt || event.phase != job.phase)
        }) {
            return Err("coordinator activity differs from worker state".into());
        }
        Ok(timeline)
    }

    pub(super) fn write(
        &mut self,
        out: &mut String,
        steps: &[Step],
        jobs: &[Job],
    ) -> Result<(), String> {
        self.capture(jobs, seconds())?;
        writeln!(out, "{VERSION}").unwrap();
        for event in &self.events {
            let steered = if event.steered { "steered" } else { "-" };
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{steered}",
                steps[event.index].id,
                event.attempt,
                event.phase.as_str(),
                event.at
            )
            .unwrap();
        }
        Ok(())
    }

    pub(super) fn delivered(&mut self, index: usize, attempt: u8) {
        self.deliveries.insert((index, attempt));
    }

    fn capture(&mut self, jobs: &[Job], at: u64) -> Result<(), String> {
        self.latest.resize(jobs.len(), None);
        for (index, job) in jobs.iter().enumerate() {
            if self
                .last(index)
                .is_some_and(|e| e.attempt == job.attempt && e.phase == job.phase)
            {
                continue;
            }
            if self.events.len() >= EVENTS_PER_JOB * jobs.len() {
                return Err("too many coordinator activity events".into());
            }
            let steered = self.deliveries.contains(&(index, job.attempt));
            self.push(Activity {
                index,
                attempt: job.attempt,
                phase: job.phase,
                at,
                steered,
            });
        }
        self.deliveries.clear();
        Ok(())
    }

    fn push(&mut self, event: Activity) {
        self.latest[event.index] = Some(self.events.len());
        self.events.push(event);
    }

    pub(super) fn completed_at(&self, index: usize, attempt: u8) -> Option<u64> {
        self.last(index)
            .filter(|event| event.phase == Phase::Done && event.attempt == attempt && event.at != 0)
            .map(|event| event.at)
    }

    fn last(&self, index: usize) -> Option<&Activity> {
        self.latest
            .get(index)
            .copied()
            .flatten()
            .map(|slot| &self.events[slot])
    }
}

impl Session {
    fn note_path(&self, index: usize, attempt: u8) -> std::path::PathBuf {
        self.path
            .join(format!("{}-{attempt}.steer", self.steps[index].id))
    }

    pub(super) fn note_for_next(&self, index: usize) -> Result<Option<String>, String> {
        let path = self.note_path(index, self.jobs[index].attempt + 1);
        read_optional(&path, MAX_NOTE)?
            .map(|note| validate_note(&note))
            .transpose()
    }

    pub(super) fn begin_review(
        &mut self,
        index: usize,
        phase: Phase,
        has_note: bool,
    ) -> Result<(), String> {
        self.jobs[index].start(phase)?;
        if has_note {
            self.timeline.delivered(index, self.jobs[index].attempt);
        }
        Ok(())
    }

    pub(super) fn record_blocker(&self, index: usize, reason: &str) -> Result<(), String> {
        let reason = normalize_report(reason)
            .unwrap_or_else(|_| "Worker returned an unreadable error".into());
        publish(&self.failure_path(index, self.jobs[index].attempt), &reason)
    }

    fn failure_path(&self, index: usize, attempt: u8) -> std::path::PathBuf {
        self.path
            .join(format!("{}-{attempt}.blocked", self.steps[index].id))
    }

    fn summary(
        &self,
        selected: Option<usize>,
        only_selected: bool,
        out: &mut dyn Write,
    ) -> Result<(), String> {
        let (offset, count) = match selected {
            Some(index) if only_selected => (index, 1),
            Some(index) => (
                index / super::STATUS_PAGE * super::STATUS_PAGE,
                super::STATUS_PAGE,
            ),
            None => (0, super::STATUS_PAGE),
        };
        writeln!(
            out,
            "Session {} · {}",
            self.path.file_name().unwrap_or_default().to_string_lossy(),
            self.backend.label()
        )
        .map_err(super::io_error)?;
        writeln!(out, "Revision and scope: {}", self.scope.display()).map_err(super::io_error)?;
        if !only_selected {
            writeln!(
                out,
                "Workers {}–{} of {}",
                offset + 1,
                (offset + count).min(self.steps.len()),
                self.steps.len()
            )
            .map_err(super::io_error)?;
        }
        for (index, step) in self.steps.iter().enumerate().skip(offset).take(count) {
            let job = self.jobs[index];
            let indicator = if selected == Some(index) { ">" } else { " " };
            let elapsed = match self
                .timeline
                .last(index)
                .map(|e| e.at)
                .filter(|at| *at != 0)
            {
                Some(at) => format!("{}s ago", seconds().saturating_sub(at)),
                None => "legacy record".into(),
            };
            writeln!(
                out,
                "{indicator} {}  {}  attempt {}  [{}]  last {elapsed}",
                step.id,
                if self.approval_holds.contains(&index) {
                    "approval"
                } else if job.phase == Phase::Queued && !super::schedule::ready(step, &self.jobs) {
                    "blocked"
                } else {
                    job.phase.as_str()
                },
                job.attempt,
                step.source
            )
            .map_err(super::io_error)?;
        }
        Ok(())
    }

    fn worker_details(&self, index: usize, out: &mut dyn Write) -> Result<(), String> {
        let attempts: Vec<_> = self
            .timeline
            .events
            .iter()
            .filter(|event| event.index == index)
            .collect();
        for event in attempts {
            let note = if event.steered {
                " · steering delivered to attempt input"
            } else {
                ""
            };
            writeln!(
                out,
                "Attempt {} {} at {}{note}",
                event.attempt,
                event.phase.as_str(),
                event.at
            )
            .map_err(super::io_error)?;
        }
        if self.note_for_next(index)?.is_some() {
            let status = if self.jobs[index].phase == Phase::Done {
                "Worker completed before the queued note could be delivered."
            } else {
                "Steering queued for the next attempt."
            };
            writeln!(out, "{status}").map_err(super::io_error)?;
        }
        Ok(())
    }

    fn handoff(&self, event: &Activity, out: &mut dyn Write) -> Result<(), String> {
        let step = &self.steps[event.index];
        writeln!(
            out,
            "{} attempt {} {}",
            step.id,
            event.attempt,
            event.phase.as_str()
        )
        .map_err(super::io_error)?;
        writeln!(out, "  Revision/scope: {}", self.scope.display()).map_err(super::io_error)?;
        let waits: Vec<_> = step
            .needs
            .iter()
            .map(|&need| self.steps[need].id.as_str())
            .collect();
        writeln!(
            out,
            "  Dependencies: {}",
            if waits.is_empty() {
                "independent".into()
            } else {
                waits.join(", ")
            }
        )
        .map_err(super::io_error)?;
        match event.phase {
            Phase::Done if self.coding.is_some() => {
                writeln!(
                    out,
                    "  Proposal: {} · typed scope and effective baseline checked.",
                    step.source
                )
                .map_err(super::io_error)?;
                writeln!(out, "  Next: inspect the edit and preview the batch.")
                    .map_err(super::io_error)?;
            }
            Phase::Done => {
                writeln!(
                    out,
                    "  Reviewed path: {} · report format checked.",
                    step.source
                )
                .map_err(super::io_error)?;
                let path = self
                    .path
                    .join(format!("{}-{}.report", step.id, event.attempt));
                if let Some(report) = read_optional(&path, super::MAX_REPORT)? {
                    let report = normalize_report(&report)?;
                    let excerpt: String = report
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(160)
                        .collect();
                    writeln!(out, "  Worker summary: {excerpt}").map_err(super::io_error)?;
                }
                writeln!(out, "  Next: inspect the draft report.").map_err(super::io_error)?;
            }
            Phase::Failed | Phase::Interrupted => {
                let reason = read_optional(
                    &self.failure_path(event.index, event.attempt),
                    super::MAX_REPORT,
                )?
                .map(|reason| normalize_report(&reason))
                .transpose()?
                .unwrap_or_else(|| {
                    if event.phase == Phase::Interrupted {
                        "Attempt ended without a validated handoff.".into()
                    } else {
                        "Worker failed before producing a validated result.".into()
                    }
                });
                let excerpt: String = reason
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect();
                writeln!(out, "  Blocker: {excerpt}").map_err(super::io_error)?;
                writeln!(
                    out,
                    "  Next: check the prerequisite or scope before explicitly retrying."
                )
                .map_err(super::io_error)?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn validate_note(note: &str) -> Result<String, String> {
    if note.trim().is_empty() || note.len() > MAX_NOTE || note.chars().any(char::is_control) {
        return Err("expected one plain-text steering note of 1 to 512 bytes".into());
    }
    normalize_report(note)
}

fn read_optional(path: &Path, limit: usize) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(super::io_error(error)),
        Ok(_) => read_text(path, limit).map(Some),
    }
}

pub(super) fn steer(
    path: &Path,
    step: &str,
    attempt: u8,
    note: &str,
    out: &mut dyn Write,
) -> Result<(), String> {
    let note = validate_note(note)?;
    let _lock = lock(&path.join("steering.lock"), "steering mailbox is busy")?;
    let session = Session::load(path.to_owned())?;
    let index = session.index(step)?;
    let job = session.jobs[index];
    if matches!(session.backend, Backend::LocalEdits | Backend::PlanEdits)
        || job.phase == Phase::Done
        || job.attempt == super::schedule::MAX_ATTEMPTS
    {
        writeln!(
            out,
            "{step}: steering unsupported for this worker's current scope or state."
        )
        .map_err(super::io_error)?;
        return Ok(());
    }
    if attempt != job.attempt + 1 {
        return Err(
            "steering attempt is stale; select the next attempt displayed for this worker".into(),
        );
    }
    let destination = session.note_path(index, attempt);
    if read_optional(&destination, MAX_NOTE)?.is_some() {
        return Err("there is already a steering note for this worker and attempt".into());
    }
    publish(&destination, &note)?;
    writeln!(out, "{step}: steering queued for attempt {attempt}.").map_err(super::io_error)?;
    Ok(())
}

pub(super) fn inspect(path: &Path, step: &str, out: &mut dyn Write) -> Result<(), String> {
    let session = Session::load(path.to_owned())?;
    let index = session.index(step)?;
    session.summary(Some(index), true, out)?;
    session.worker_details(index, out)
}

pub(super) fn inbox(path: &Path, acknowledge: bool, out: &mut dyn Write) -> Result<(), String> {
    let _lock = if acknowledge {
        Some(lock(&path.join("inbox.lock"), "coordinator inbox is busy")?)
    } else {
        None
    };
    let session = Session::load(path.to_owned())?;
    let cursor = path.join("inbox-read");
    let read = match read_optional(&cursor, 32)? {
        Some(text) => text
            .trim_end()
            .parse::<usize>()
            .map_err(|_| "invalid inbox cursor")?,
        None => 0,
    };
    if read > session.timeline.events.len() {
        return Err("inbox cursor exceeds activity history".into());
    }
    let mut unread = 0;
    let mut through = session.timeline.events.len();
    for (slot, event) in session.timeline.events.iter().enumerate().skip(read) {
        if terminal(event.phase) {
            unread += 1;
            if unread <= super::STATUS_PAGE {
                session.handoff(event, out)?;
            } else if unread == super::STATUS_PAGE + 1 {
                through = slot;
            }
        }
    }
    writeln!(out, "{unread} unread handoff(s).").map_err(super::io_error)?;
    if through < session.timeline.events.len() {
        writeln!(
            out,
            "Showing the first {}; acknowledge to read the next page.",
            super::STATUS_PAGE
        )
        .map_err(super::io_error)?;
    }
    out.flush().map_err(super::io_error)?;
    if acknowledge {
        publish(&cursor, &format!("{through}\n"))?;
    }
    Ok(())
}

pub(super) fn watch(path: &Path, seconds: u64, out: &mut dyn Write) -> Result<(), String> {
    if !(1..=3600).contains(&seconds) {
        return Err("watch duration must be from 1 to 3600 seconds".into());
    }
    let started = Instant::now();
    let duration = Duration::from_secs(seconds);
    let current = || -> Result<_, String> {
        let state = match fs::symlink_metadata(path.join("state")) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(super::io_error(err)),
            Ok(state) => state,
        };
        if !super::plain_file(&state) {
            return Err("invalid worker state file".into());
        }
        Ok(Some((
            state.modified().map_err(super::io_error)?,
            state.len(),
        )))
    };
    let mut identity = current()?;
    let mut cursor = Session::load(path.to_owned())?.timeline.events.len();
    let mut checked = Instant::now();
    writeln!(
        out,
        "Watching new local worker events; use inbox for saved handoffs."
    )
    .map_err(super::io_error)?;
    out.flush().map_err(super::io_error)?;
    while started.elapsed() < duration {
        let next = current()?;
        if next.is_some() && (next != identity || checked.elapsed() >= Duration::from_secs(2)) {
            let session = Session::load(path.to_owned())?;
            let events = &session.timeline.events;
            for event in events.get(cursor..).ok_or("worker event history changed")? {
                writeln!(
                    out,
                    "{} attempt {} {}",
                    session.steps[event.index].id,
                    event.attempt,
                    event.phase.as_str()
                )
                .map_err(super::io_error)?;
            }
            out.flush().map_err(super::io_error)?;
            cursor = events.len();
            identity = next;
            checked = Instant::now();
        }
        std::thread::sleep(
            Duration::from_millis(250).min(duration.saturating_sub(started.elapsed())),
        );
    }
    Ok(())
}

pub(super) fn tui(path: &Path) -> Result<(), String> {
    let mut out = io::stdout();
    if !io::stdin().is_terminal()
        || !out.is_terminal()
        || std::env::var("TERM").as_deref() == Ok("dumb")
    {
        let session = Session::load(path.to_owned())?;
        session.summary(None, false, &mut out)?;
        return inbox(path, false, &mut out);
    }
    let mut input = io::stdin().lock();
    let mut selected = 0;
    loop {
        let session = Session::load(path.to_owned())?;
        writeln!(out, "\x1b[2J\x1b[HMRML agent coordinator\n").map_err(super::io_error)?;
        session.summary(Some(selected), false, &mut out)?;
        writeln!(out, "\nActivity").map_err(super::io_error)?;
        session.worker_details(selected, &mut out)?;
        writeln!(out, "\nCentral inbox").map_err(super::io_error)?;
        inbox(path, false, &mut out)?;
        writeln!(
            out,
            "\nEnter j/k to select, s NOTE to steer, a to acknowledge, r to refresh, q to quit."
        )
        .map_err(super::io_error)?;
        write!(out, "> ").map_err(super::io_error)?;
        out.flush().map_err(super::io_error)?;
        let mut line = String::new();
        use std::io::BufRead as _;
        if input
            .by_ref()
            .take(1024)
            .read_line(&mut line)
            .map_err(super::io_error)?
            == 0
        {
            return Ok(());
        }
        if line.len() == 1024 && !line.ends_with('\n') {
            return Err("terminal command exceeds its size limit".into());
        }
        let command = line.trim_end_matches(['\r', '\n']);
        let message = match command {
            "q" => return Ok(()),
            "j" => {
                selected = (selected + 1).min(session.steps.len() - 1);
                None
            }
            "k" => {
                selected = selected.saturating_sub(1);
                None
            }
            "r" | "" => None,
            "a" => {
                let mut result = Vec::new();
                Some(inbox(path, true, &mut result).map(|()| "Inbox acknowledged.".to_owned()))
            }
            command if command.starts_with("s ") => {
                let mut result = Vec::new();
                Some(
                    steer(
                        path,
                        &session.steps[selected].id,
                        session.jobs[selected].attempt + 1,
                        &command[2..],
                        &mut result,
                    )
                    .map(|()| String::from_utf8_lossy(&result).trim().to_owned()),
                )
            }
            _ => Some(Err("Unknown key. Use j, k, s NOTE, a, r or q.".into())),
        };
        if let Some(message) = message {
            let message = message.unwrap_or_else(|error| error);
            writeln!(out, "{message} Press Enter.").map_err(super::io_error)?;
            out.flush().map_err(super::io_error)?;
            let mut pause = String::new();
            if input
                .by_ref()
                .take(1024)
                .read_line(&mut pause)
                .map_err(super::io_error)?
                == 0
            {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{create, ephemeral_path, fake_review};

    const PLAN: &str = concat!(
        "mrml-agent-plan-v1\n",
        "one\t-\tREADME.md\tReview the headline.\n",
        "two\t-\tdocs/BUILD.md\tReview the guide.\n",
    );

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = ephemeral_path(Path::new("target"), "central-fixture");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::create_dir(root.join("sessions")).unwrap();
            fs::write(root.join("README.md"), "# Heading\n").unwrap();
            fs::write(root.join("docs/BUILD.md"), "# Guide\n").unwrap();
            Self(root)
        }

        fn session(&self, backend: Backend) -> Session {
            let root = self.0.canonicalize().unwrap();
            let base = root.join("sessions");
            create(&root, &base, "review", PLAN, backend).unwrap();
            Session::load(base.join("review")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parallel_completions_feed_the_inbox_once_and_steering_reaches_only_the_target() {
        let fixture = Fixture::new();
        let mut session = fixture.session(Backend::Fake);
        let path = session.path.clone();
        let mut message = Vec::new();
        assert!(steer(&path, "two", 2, "Wrong attempt", &mut message).is_err());
        steer(&path, "two", 1, "Check the guide heading.", &mut message).unwrap();
        assert!(String::from_utf8(message).unwrap().contains("queued"));
        assert!(steer(&path, "two", 1, "Duplicate", &mut Vec::new()).is_err());
        // The mailbox uses a separate lock so it can be filled while a worker owns the session.
        let owner = lock(&path.join("session.lock"), "worker busy").unwrap();
        steer(
            &path,
            "one",
            1,
            "Check only the introduction.",
            &mut Vec::new(),
        )
        .unwrap();
        drop(owner);

        session.resume(fake_review).unwrap();
        let mut reloaded = Session::load(path.clone()).unwrap();
        assert!(
            reloaded
                .report(0)
                .unwrap()
                .contains("Check only the introduction")
        );
        assert!(
            !reloaded
                .report(1)
                .unwrap()
                .contains("Check only the introduction")
        );
        assert!(
            reloaded
                .report(1)
                .unwrap()
                .contains("Check the guide heading")
        );
        let mut visit = Vec::new();
        inbox(&path, true, &mut visit).unwrap();
        let visible = String::from_utf8(visit).unwrap();
        assert_eq!(visible.matches("attempt 1 completed").count(), 2);
        assert!(visible.contains("2 unread handoff(s)"));
        reloaded.resume(fake_review).unwrap();
        let mut reopened = Vec::new();
        inbox(&path, false, &mut reopened).unwrap();
        assert_eq!(
            String::from_utf8(reopened).unwrap(),
            "0 unread handoff(s).\n"
        );
        let mut inspect_result = Vec::new();
        inspect(&path, "two", &mut inspect_result).unwrap();
        assert!(
            String::from_utf8(inspect_result)
                .unwrap()
                .contains("steering delivered")
        );
    }

    #[test]
    fn large_logical_queue_pages_inbox_while_one_branch_awaits_approval() {
        let fixture = Fixture::new();
        let mut plan = String::from("mrml-agent-plan-v1\n");
        for index in 0..24 {
            let source = format!("docs/worker-{index}.md");
            fs::write(fixture.0.join(&source), "# Review note\n").unwrap();
            let needs = if index == 1 { "worker-0" } else { "-" };
            writeln!(
                plan,
                "worker-{index}\t{needs}\t{source}\tCheck the heading."
            )
            .unwrap();
        }
        let root = fixture.0.canonicalize().unwrap();
        let base = root.join("sessions");
        super::super::create_session(&root, &base, "wide", &plan, Backend::Fake, None, 2).unwrap();
        let path = base.join("wide");
        let mut session = Session::load(path.clone()).unwrap();
        session.approval_holds.insert(0);
        session.save().unwrap();
        assert!(session.ready_jobs(100).len() <= 2);
        session.resume(fake_review).unwrap();

        let mut session = Session::load(path.clone()).unwrap();
        assert_eq!(session.jobs[0], Job::default());
        assert_eq!(session.jobs[1], Job::default());
        assert!(
            session.jobs[2..]
                .iter()
                .all(|job| job.phase == Phase::Done && job.attempt == 1)
        );
        for (shown, unread) in [(16, 22), (6, 6)] {
            let mut page = Vec::new();
            inbox(&path, true, &mut page).unwrap();
            let page = String::from_utf8(page).unwrap();
            assert_eq!(page.matches("attempt 1 completed").count(), shown);
            assert!(page.contains(&format!("{unread} unread handoff(s)")));
        }
        session.approval_holds.remove(&0);
        session.save().unwrap();
        session.resume(fake_review).unwrap();
        let mut last = Vec::new();
        inbox(&path, true, &mut last).unwrap();
        let last = String::from_utf8(last).unwrap();
        assert!(last.contains("2 unread handoff(s)"));
        assert!(last.contains("worker-0 attempt 1 completed"));
        assert!(last.contains("worker-1 attempt 1 completed"));
    }

    #[test]
    fn interrupted_attempt_is_reported_once_and_a_stale_steer_cannot_change_a_retry() {
        let fixture = Fixture::new();
        let mut session = fixture.session(Backend::Fake);
        session.jobs[0].start(Phase::Running).unwrap();
        session.save().unwrap();
        let path = session.path.clone();
        let mut resumed = Session::load(path.clone()).unwrap();
        assert!(steer(&path, "one", 1, "Stale", &mut Vec::new()).is_err());
        steer(
            &path,
            "one",
            2,
            "Resume the existing scope.",
            &mut Vec::new(),
        )
        .unwrap();
        resumed.resume(fake_review).unwrap();
        assert_eq!(resumed.jobs[0].phase, Phase::Interrupted);
        resumed.jobs[0].retry().unwrap();
        resumed.save().unwrap();
        resumed.resume(fake_review).unwrap();
        assert!(
            resumed
                .report(0)
                .unwrap()
                .contains("Resume the existing scope.")
        );
        let mut records = Vec::new();
        inbox(&path, false, &mut records).unwrap();
        let text = String::from_utf8(records).unwrap();
        assert_eq!(text.matches("one attempt 1 interrupted").count(), 1);
        assert_eq!(text.matches("one attempt 2 completed").count(), 1);
    }
}
