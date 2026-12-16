//! Foreground owner-supervised runner for scoped local work.
use super::{
    Backend, MAX_STATE, Phase, Session, coding, ephemeral_path, fake_review, io_error, lock,
    publish, read_text,
};
use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const MAX_WINDOW_SECONDS: u64 = 86_400;
const RUNNER_BUSY: &str = "a foreground runner already owns this session";
const SESSION_BUSY: &str = "session already active";

struct Options {
    window: Option<Duration>,
    cap: Option<usize>,
    preview: bool,
    stage: Option<(String, String)>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut rest = args;
        let mut preview = false;
        let mut window = None;
        let mut cap = None;
        let mut stage = None;
        while let Some((flag, tail)) = rest.split_first() {
            match (flag.as_str(), tail) {
                ("--stage", [profile, model, tail @ ..]) if stage.is_none()
                    && crate::edit_batch::valid_profile(profile)
                    && crate::edit_batch::valid_model(model) =>
                {
                    stage = Some((profile.clone(), model.clone()));
                    rest = tail;
                }
                ("--preview", tail) if !preview => {
                    preview = true;
                    rest = tail;
                }
                ("--max-seconds", [value, tail @ ..]) if window.is_none() => {
                    let seconds = value
                        .parse::<u64>()
                        .map_err(|_| "invalid runner time cap")?;
                    if !(1..=MAX_WINDOW_SECONDS).contains(&seconds) {
                        return Err("runner time cap must be from 1 to 86400 seconds".into());
                    }
                    window = Some(Duration::from_secs(seconds));
                    rest = tail;
                }
                ("--attempt-cap", [value, tail @ ..]) if cap.is_none() => {
                    let count = value
                        .parse::<usize>()
                        .map_err(|_| "invalid runner attempt cap")?;
                    if count == 0 {
                        return Err("runner attempt cap must be positive".into());
                    }
                    cap = Some(count);
                    rest = tail;
                }
                _ => return Err(
                    "use distinct --preview, --max-seconds SECONDS, --attempt-cap CAP or --stage PROFILE MODEL options"
                        .into(),
                ),
            }
        }
        Ok(Self {
            window,
            cap,
            preview,
            stage,
        })
    }
}

pub(super) fn serve(root: &Path, base: &Path, path: &Path, args: &[String]) -> Result<(), String> {
    let options = Options::parse(args)?;
    let _owner = lock(&path.join("runner.lock"), RUNNER_BUSY)?;
    if options.stage.is_some() && Session::load(path.to_owned())?.backend != Backend::PlanEdits {
        return Err("offline staging requires a plan-edits session".into());
    }
    let tag = ephemeral_path(path, "runner");
    let id = tag
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid runner ID")?;
    let mut activity = Running {
        id,
        last: String::new(),
    };
    activity.report(path, "starting")?;
    let result = run(root, base, path, &options, &mut activity);
    let description = match &result {
        Ok(()) => format!("stopped ({})", activity.last),
        Err(error) => format!("stopped on error: {error}"),
    };
    activity.report(path, &description)?;
    result
}

struct Running<'a> {
    id: &'a str,
    last: String,
}

impl Running<'_> {
    fn report(&mut self, path: &Path, state: &str) -> Result<(), String> {
        if self.last != state {
            publish(
                &path.join("runner-status"),
                &format!("{}\n{state}\n", self.id),
            )?;
            self.last = state.into();
            println!("Runner: {state}");
        }
        Ok(())
    }
}

fn run(
    root: &Path,
    base: &Path,
    path: &Path,
    options: &Options,
    activity: &mut Running<'_>,
) -> Result<(), String> {
    let started = Instant::now();
    let starting_delay = Duration::from_millis(125);
    let mut delay = starting_delay;
    let mut held_state = None;
    let mut previewed = false;
    loop {
        if stop_requested(path, activity.id)? {
            activity.report(path, "stop requested; finishing owner-supervised run")?;
            return Ok(());
        }
        if options
            .window
            .is_some_and(|window| started.elapsed() >= window)
        {
            activity.report(path, "time cap reached")?;
            return Ok(());
        }

        let ran = match lock(&path.join("session.lock"), SESSION_BUSY) {
            Ok(_exclusive) => {
                let mut session = Session::load(path.to_owned())?;
                let used = session
                    .jobs
                    .iter()
                    .map(|job| usize::from(job.attempt))
                    .sum::<usize>();
                let cap = options
                    .cap
                    .unwrap_or(session.jobs.len() * usize::from(super::schedule::MAX_ATTEMPTS));
                let remaining = cap.saturating_sub(used);
                let state = coding::digest(&read_text(&path.join("state"), MAX_STATE)?);
                if held_state.as_deref() == Some(state.as_str()) {
                    false
                } else if let Err(error) = session.scope.verify_revision(root) {
                    activity.report(path, &format!("held — {error}"))?;
                    held_state = Some(state);
                    false
                } else if session.backend == Backend::PlanEdits {
                    if let Some((profile, model)) = &options.stage
                        && remaining != 0
                        && !session.ready_jobs(remaining).is_empty()
                    {
                        match session.prepare_plan_batch(
                            root,
                            profile,
                            model,
                            remaining.min(crate::edit_batch::MAX_REQUESTS),
                        ) {
                            Ok(()) => true,
                            Err(error) => {
                                activity.report(path, &format!("held - {error}"))?;
                                held_state = Some(state);
                                false
                            }
                        }
                    } else {
                        activity.report(
                            path,
                            &format!(
                                "{} staged batch(es); live submission awaits the operator",
                                session.reservations.len(),
                            ),
                        )?;
                        false
                    }
                } else if matches!(session.backend, Backend::ChatGptPlan | Backend::Manual) {
                    activity.report(path, "external work awaits the operator")?;
                    false
                } else {
                    session.mark_interrupted()?;
                    let complete = session.jobs.iter().all(|job| job.phase == Phase::Done);
                    if options.preview
                        && complete
                        && session.backend == Backend::LocalEdits
                        && !previewed
                    {
                        match session.repair_preview(root, base) {
                            Ok(()) => {
                                previewed = true;
                                true
                            }
                            Err(error) => {
                                activity.report(path, &format!("held — {error}"))?;
                                held_state = Some(state);
                                false
                            }
                        }
                    } else if complete {
                        activity.report(path, "all steps complete; waiting for stop")?;
                        false
                    } else if remaining == 0 {
                        activity.report(
                            path,
                            &format!("attempt cap reached ({used}/{}); awaiting operator", cap),
                        )?;
                        false
                    } else {
                        let ready = session.ready_jobs(remaining);
                        if !ready.is_empty() {
                            activity.report(
                                path,
                                &format!("local work active ({used}/{cap} attempts)"),
                            )?;
                            (match session.backend {
                                Backend::Fake => session.review_wave(fake_review, remaining)?,
                                Backend::LocalEdits => {
                                    session.edit_wave(coding::propose, remaining)?
                                }
                                _ => 0,
                            }) > 0
                        } else {
                            activity.report(
                                path,
                                "pending prerequisites or an explicitly held attempt",
                            )?;
                            false
                        }
                    }
                }
            }
            Err(error) if error == SESSION_BUSY => {
                activity.report(path, "waiting for the session owner")?;
                false
            }
            Err(error) => return Err(error),
        };
        if ran {
            delay = starting_delay;
        } else {
            if let Some(window) = options.window {
                thread::sleep(delay.min(window.saturating_sub(started.elapsed())));
            } else {
                thread::sleep(delay);
            }
            delay = (delay * 2).min(Duration::from_secs(2));
        }
    }
}

fn stop_requested(path: &Path, id: &str) -> Result<bool, String> {
    let signal = path.join("runner-stop");
    match fs::symlink_metadata(&signal) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(error)),
        Ok(_) => Ok(read_text(&signal, 128)?.trim_end() == id),
    }
}

pub(super) fn stop(path: &Path) -> Result<(), String> {
    match lock(&path.join("runner.lock"), RUNNER_BUSY) {
        Ok(_) => return Err("there is no active foreground runner for this session".into()),
        Err(error) if error == RUNNER_BUSY => {}
        Err(error) => return Err(error),
    }
    let record = read_text(&path.join("runner-status"), 1024)?;
    let id = record.lines().next().ok_or("missing runner identity")?;
    publish(&path.join("runner-stop"), &format!("{id}\n"))?;
    println!("Graceful stop requested.");
    Ok(())
}

pub(super) fn status(path: &Path) -> Result<(), String> {
    let record = path.join("runner-status");
    match lock(&path.join("runner.lock"), RUNNER_BUSY) {
        Ok(_available) => println!("Runner: idle or stopped"),
        Err(error) if error == RUNNER_BUSY => println!("Runner: foreground owner active"),
        Err(error) => return Err(error),
    }
    match fs::symlink_metadata(&record) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
        Ok(_) => {
            let status = read_text(&record, 1024)?;
            println!(
                "Last runner activity: {}",
                status.lines().nth(1).ok_or("invalid runner activity")?
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{create, read_text};
    use std::path::PathBuf;

    struct Fixture(PathBuf);

    impl Fixture {
        fn with_backend(backend: Backend) -> Self {
            let root = ephemeral_path(Path::new("target"), "serve-fixture");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::create_dir(root.join("sessions")).unwrap();
            fs::write(root.join("README.md"), "Old readme.\n").unwrap();
            fs::write(root.join("docs/BUILD.md"), "Old guide.\n").unwrap();
            let root = root.canonicalize().unwrap();
            let plan = concat!(
                "mrml-agent-edit-plan-v1\n",
                "one\t-\tREADME.md\tOld readme.\tNew readme.\n",
                "two\t-\tdocs/BUILD.md\tOld guide.\tNew guide.\n",
            );
            create(&root, &root.join("sessions"), "serve", plan, backend).unwrap();
            Self(root)
        }

        fn base(&self) -> PathBuf {
            self.0.join("sessions")
        }

        fn path(&self) -> PathBuf {
            self.base().join("serve")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn runner_caps_are_durable_and_a_second_owner_is_refused() {
        let fixture = Fixture::with_backend(Backend::LocalEdits);
        let path = fixture.path();
        let owner = lock(&path.join("runner.lock"), RUNNER_BUSY).unwrap();
        assert_eq!(
            serve(&fixture.0, &fixture.base(), &path, &[]),
            Err(RUNNER_BUSY.into())
        );
        drop(owner);
        let args = [
            "--max-seconds".into(),
            "1".into(),
            "--attempt-cap".into(),
            "1".into(),
        ];
        serve(&fixture.0, &fixture.base(), &path, &args).unwrap();
        let session = Session::load(path.clone()).unwrap();
        assert_eq!(session.jobs.iter().map(|job| job.attempt).sum::<u8>(), 1);
        serve(&fixture.0, &fixture.base(), &path, &args).unwrap();
        assert_eq!(
            Session::load(path.clone())
                .unwrap()
                .jobs
                .iter()
                .map(|job| job.attempt)
                .sum::<u8>(),
            1
        );
        assert!(
            read_text(&path.join("runner-status"), 1024)
                .unwrap()
                .contains("time cap reached")
        );

        let resumed = [
            "--max-seconds".into(),
            "1".into(),
            "--attempt-cap".into(),
            "2".into(),
            "--preview".into(),
        ];
        serve(&fixture.0, &fixture.base(), &path, &resumed).unwrap();
        let session = Session::load(path.clone()).unwrap();
        assert!(session.jobs.iter().all(|job| job.phase == Phase::Done));
        let previews = || {
            fs::read_dir(&path)
                .unwrap()
                .filter(|entry| {
                    entry
                        .as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("runner-preview-")
                })
                .count()
        };
        assert_eq!(previews(), 1);
        serve(&fixture.0, &fixture.base(), &path, &resumed).unwrap();
        assert_eq!(previews(), 1);
    }

    #[test]
    fn runner_leaves_provider_approval_to_the_operator() {
        let fixture = Fixture::with_backend(Backend::PlanEdits);
        let path = fixture.path();
        let mut prepared = Session::load(path.clone()).unwrap();
        prepared
            .prepare_plan_batch(&fixture.0, "personal", "fixture-model", 1)
            .unwrap();
        let original = prepared.reservations;
        serve(
            &fixture.0,
            &fixture.base(),
            &path,
            &["--max-seconds".into(), "1".into()],
        )
        .unwrap();
        let recovered = Session::load(path).unwrap();
        assert_eq!(recovered.reservations, original);
        assert_eq!(recovered.jobs[0].phase, Phase::AwaitingReport);
        assert_eq!(recovered.jobs[1].attempt, 0);
    }
}
