use super::{ingest, transcript};
use mrml_crypto::Sha256;
use mrml_git_core::ObjectFormat;
use mrml_gitd::{
    GitdConfig, GitdConfigError, MIRROR_FRONTIER_FILE, check_configured_mirror, load_deployment_catalog,
    load_gitd_config, validate_configured_mirror, verify_mirror_commit_transition,
};
use mrml_openpgp::{
    DigestAlgorithm, MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES,
    SigningKeyV6, sign_detached_v6_ascii_with_salt,
};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, Sender},
};

const CHILD_ROOT: &str = "MRML_TEST_MIRROR_RECOVERY_ROOT";
const STOP_AT: &str = "MRML_TEST_MIRROR_RECOVERY_STOP_AT";
const REPOSITORY: &str = "owner/mirror";
const HEAD: &str = "refs/heads/main\n";
const TIP_1: &str = "7f0183567bf999682900948d7f354fc6038db075a26a1aaf429afc45efc5ab83";
const TIP_2: &str = "89f98e36df763fb98f237bd6fcf3d8ffe1d38d86fe4979baf8ba1208c13a46c7";
const REF_TAG: &str = "ab80a33e30b41e8f6cb486fdfe01041c4b1c78d52fa44727b17f7d7081eaa65f";
const COMMIT_PIN: &str = "c4eea0ce5a4cdaa11ef2bba07da692f38356b749d62225dd3a7aa1a909d7018f";

pub(super) fn stop_at(stage: &str) {
    if std::env::var_os(CHILD_ROOT).is_some() && std::env::var(STOP_AT).as_deref() == Ok(stage) {
        eprintln!("interrupted mirror publication at {stage}");
        std::process::exit(86);
    }
}

#[test]
fn p521_promotion_recovers_at_each_commit_boundary() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = PathBuf::from(root);
        if std::env::var_os(STOP_AT).is_some() {
            promote(&root, 2);
            panic!("publisher returned without reaching the selected failpoint");
        }
        let config = configuration(&root);
        let catalog = load_deployment_catalog(&config).unwrap();
        let offline = check_configured_mirror(&config, &catalog);
        let hosted = validate_configured_mirror(&config, &catalog);
        match (offline, hosted) {
            (Ok((generation, head, tip)), Ok(())) => {
                assert_eq!(head.as_str(), HEAD.trim_end());
                println!("checked mirror generation={generation} tip={tip}");
            }
            (Err(error), Err(_)) => println!("refused mirror reopen: {error}"),
            outcome => panic!("offline and hosted mirror checks disagreed: {outcome:?}"),
        }
        return;
    }

    for (stage, committed) in [
        ("before-receipt", false),
        ("receipt-synced", false),
        ("snapshot-synced", false),
        ("pending-synced", false),
        ("active-renamed", true),
        ("active-synced", true),
    ] {
        let fixture = Fixture::new(stage);
        let root = &fixture.0;
        let export = root.join("export");
        promote(root, 1);
        let old_receipt = fs::read(export.join("snapshot-1").join(MIRROR_FRONTIER_FILE)).unwrap();

        let stopped = run_child(root, Some(stage));
        let stderr = String::from_utf8_lossy(&stopped.stderr);
        assert!(matches!(stopped.status.code(), Some(86 | 101)), "{stopped:?}");
        assert!(stderr.contains(&format!("interrupted mirror publication at {stage}")), "{stopped:?}");
        assert_eq!(fs::read(export.join("snapshot-1").join(MIRROR_FRONTIER_FILE)).unwrap(), old_receipt);
        let expected = if committed { (2, TIP_2) } else { (1, TIP_1) };
        assert_eq!(fs::read_to_string(export.join("active")).unwrap(), format!("{}\n", expected.0));
        reopened(root, &format!("checked mirror generation={} tip={}", expected.0, expected.1));

        let candidate = export.join("candidate-2");
        let published = export.join("snapshot-2");
        let pending = export.join("pending-2");
        match stage {
            "before-receipt" => assert!(candidate.is_dir() && !candidate.join(MIRROR_FRONTIER_FILE).exists()),
            "receipt-synced" => assert_eq!(fs::metadata(candidate.join(MIRROR_FRONTIER_FILE)).unwrap().len(), 32),
            "snapshot-synced" => assert!(published.join(MIRROR_FRONTIER_FILE).is_file() && !pending.exists()),
            "pending-synced" => assert_eq!(fs::read_to_string(&pending).unwrap(), "2\n"),
            _ => assert!(published.join(MIRROR_FRONTIER_FILE).is_file() && !pending.exists()),
        }
        if stage == "pending-synced" {
            // The next publisher takes the released lock. It uses a new generation
            // and leaves the already durable orphan untouched.
            let orphan_receipt = fs::read(published.join(MIRROR_FRONTIER_FILE)).unwrap();
            promote(root, 3);
            reopened(root, &format!("checked mirror generation=3 tip={TIP_2}"));
            assert_eq!(fs::read(published.join(MIRROR_FRONTIER_FILE)).unwrap(), orphan_receipt);
            assert_eq!(fs::read_to_string(&pending).unwrap(), "2\n");
        }
        if stage == "active-synced" {
            check_policy_mismatches(root);
        }
        println!("PASS {stage}: last-good generation {}", expected.0);
    }
}

fn run_child(root: &Path, stop: Option<&str>) -> Output {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", "mirror_ingest::recovery_tests::p521_promotion_recovers_at_each_commit_boundary", "--nocapture"])
        .env(CHILD_ROOT, root);
    if let Some(stage) = stop {
        child.env(STOP_AT, stage);
    }
    child.output().unwrap()
}

fn reopened(root: &Path, expected: &str) {
    let output = run_child(root, None);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && stdout.contains(expected), "{expected}: {output:?}");
}

#[test]
fn p521_first_admission_requires_independently_configured_trust() {
    for case in ["missing-key", "wrong-pin", "missing-frontier", "wrong-repository"] {
        let fixture = Fixture::new(case);
        let root = &fixture.0;
        let config_path = root.join("gitd.conf");
        let original = fs::read_to_string(&config_path).unwrap();
        let changed = match case {
            "missing-key" => original.replace("commit.pub", "missing.pub"),
            "wrong-pin" => original.replace(COMMIT_PIN, &"aa".repeat(32)),
            "missing-frontier" => original.replace("frontier.key", "missing-frontier.key"),
            "wrong-repository" => original.replace("sha256_mirror=owner/mirror", "sha256_mirror=owner/other"),
            _ => unreachable!(),
        };
        fs::write(&config_path, changed).unwrap();
        let refusal = try_promote(root, 1).unwrap_err().to_string();
        match case {
            "wrong-pin" => assert_eq!(refusal, "P-521 key does not match the configured pin"),
            "wrong-repository" => assert_eq!(refusal, "mirror snapshot signature verification failed"),
            _ => {
                let candidate = root.join("export/candidate-1");
                assert!(candidate.join("verified.snapshot").is_file(), "{refusal}");
                assert!(!candidate.join(MIRROR_FRONTIER_FILE).exists());
            }
        }
        assert!(!root.join("export/active").exists(), "{refusal}");
        assert!(!root.join("export/snapshot-1").exists(), "{refusal}");
        println!("PASS first admission refused {case}");
    }

    let fixture = Fixture::new("onboarding");
    let root = &fixture.0;
    let config_path = root.join("gitd.conf");
    let original = fs::read_to_string(&config_path).unwrap();
    for field in ["mirror_p521_key=", "mirror_p521_key_sha256=", "mirror_frontier_key=", "mirror_key_sha256="] {
        let partial = original.lines().filter(|line| !line.starts_with(field))
            .collect::<Vec<_>>().join("\n");
        fs::write(&config_path, partial).unwrap();
        assert_eq!(load_gitd_config(&config_path), Err(GitdConfigError::InvalidValue));
    }
    fs::write(&config_path, original.replace("sha256_mirror=", "sha1_mirror=")).unwrap();
    assert_eq!(load_gitd_config(&config_path), Err(GitdConfigError::InvalidValue));

    let without_policy = original.lines().filter(|line| {
        !line.starts_with("mirror_p521_") && !line.starts_with("mirror_frontier_key=")
    }).collect::<Vec<_>>().join("\n");
    for (settings, format) in [
        (without_policy.clone(), ObjectFormat::Sha256),
        (without_policy.replace("sha256_mirror=", "sha1_mirror=")
            .replace("mirror_key_sha256=", "sha1_mirror_key_sha256="), ObjectFormat::Sha1),
    ] {
        fs::write(&config_path, settings).unwrap();
        let config = configuration(root);
        assert_eq!(config.mirror.as_ref().unwrap().2, format);
        assert_eq!(verify_mirror_commit_transition(
            &config, None, 1, &root.join("no-candidate"), "",
        ).unwrap(), None);
    }

    fs::write(&config_path, &original).unwrap();
    reopened(root, "refused mirror reopen: no active snapshot");
    promote(root, 1);
    assert_eq!(fs::read_to_string(root.join("export/active")).unwrap(), "1\n");
    assert_eq!(fs::metadata(root.join("export/snapshot-1").join(MIRROR_FRONTIER_FILE)).unwrap().len(), 32);
    reopened(root, &format!("checked mirror generation=1 tip={TIP_1}"));
    println!("PASS complete opt-in admitted the independently recorded root and reopened its receipt");
    fs::write(&config_path, format!("{original}mirror_p521_genesis_tip={TIP_1}\n")).unwrap();
    reopened(root, "refused mirror reopen: P-521 frontier authentication failed");
    println!("PASS an existing unpinned receipt could not establish a pinned genesis");
}

#[test]
fn p521_genesis_pin_controls_first_admission_and_survives_reopen() {
    let fixture = Fixture::new("genesis-pin");
    let root = &fixture.0;
    let config_path = root.join("gitd.conf");
    let original = fs::read_to_string(&config_path).unwrap();
    for invalid in [TIP_1.to_ascii_uppercase(), TIP_1[..40].to_owned(), "0".repeat(64)] {
        fs::write(&config_path, format!("{original}mirror_p521_genesis_tip={invalid}\n")).unwrap();
        assert_eq!(load_gitd_config(&config_path), Err(GitdConfigError::InvalidValue));
    }
    let pin = format!("mirror_p521_genesis_tip={TIP_1}\n");
    let without_policy = original.lines().filter(|line| {
        !line.starts_with("mirror_p521_") && !line.starts_with("mirror_frontier_key=")
    }).collect::<Vec<_>>().join("\n");
    fs::write(&config_path, format!("{without_policy}\n{pin}")).unwrap();
    assert_eq!(load_gitd_config(&config_path), Err(GitdConfigError::InvalidValue));
    let pinned = format!("{original}{pin}");
    fs::write(&config_path, &pinned).unwrap();

    // The merge and every parent are already signed by the exact pinned key.
    // Only its authenticated HEAD tip differs from the requested genesis tip.
    let refusal = try_promote_pack(root, 1, "merge").unwrap_err();
    assert_eq!(refusal.to_string(), "signed snapshot HEAD does not match the configured P-521 genesis tip");
    let export = root.join("export");
    assert!(!export.join("active").exists());
    assert!(!export.join("snapshot-1").exists());
    assert!(!export.join("candidate-1").join(MIRROR_FRONTIER_FILE).exists());
    reopened(root, "refused mirror reopen: no active snapshot");
    println!("PASS fully signed wrong tip refused before first receipt or selection");

    try_promote_pack(root, 2, "initial").unwrap();
    reopened(root, &format!("checked mirror generation=2 tip={TIP_1}"));
    assert_eq!(fs::metadata(export.join("snapshot-2").join(MIRROR_FRONTIER_FILE)).unwrap().len(), 32);
    try_promote_pack(root, 3, "merge").unwrap();
    reopened(root, &format!("checked mirror generation=3 tip={TIP_2}"));
    println!("PASS exact tip admitted and a later signed tip advanced after restart");

    for different_policy in [&original, &pinned.replace(TIP_1, TIP_2)] {
        fs::write(&config_path, different_policy).unwrap();
        reopened(root, "refused mirror reopen: P-521 frontier authentication failed");
    }
    fs::write(&config_path, pinned).unwrap();
    reopened(root, &format!("checked mirror generation=3 tip={TIP_2}"));
    println!("PASS active receipt required the original genesis authorization");
}

#[test]
fn p521_reader_keeps_last_good_while_verified_publication_is_paused() {
    let fixture = Fixture::new("paused-publication");
    let root = &fixture.0;
    let config = root.join("gitd.conf");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{original}mirror_p521_genesis_tip={TIP_1}\n")).unwrap();
    promote(root, 1);

    let export = root.join("export");
    let active = export.join("active");
    let last_good_receipt = export.join("snapshot-1").join(MIRROR_FRONTIER_FILE);
    let receipt_bytes = fs::read(&last_good_receipt).unwrap();

    // Prepare the public fixture inputs before the publisher watchdog starts.
    // Ingest still authenticates those bytes and verifies the transition.
    let input = root.join("merge");
    let public_key = prepare_fixture_pack(2, &input);
    let cutoff = AtomicBool::new(false);
    std::thread::scope(|scope| {
        use std::sync::mpsc::RecvTimeoutError;

        let (verified, wait_for_verification) = std::sync::mpsc::channel();
        let (resume, wait_for_resume) = std::sync::mpsc::channel();
        let (terminal, terminal_report) = std::sync::mpsc::channel();
        let cutoff = &cutoff;
        let publisher = scope.spawn(move || {
            let result = promote_prepared_fixture(&configuration(root), 2, &input, &public_key, move || {
                await_publisher_resume(verified, wait_for_resume)
            });
            let _ = terminal.send(PublisherTerminal::sample(&result, cutoff));
            result.map_err(|error| error.to_string())
        });
        match wait_for_verification.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(()) => {}
            Err(RecvTimeoutError::Disconnected) => match publisher.join() {
                Ok(Err(error)) => panic!("publisher failed before the verified pause: {error}"),
                Ok(Ok(())) => panic!("publisher exited without the verified pause"),
                Err(panic) => std::panic::resume_unwind(panic),
            },
            Err(RecvTimeoutError::Timeout) => {
                cutoff.store(true, Ordering::SeqCst);
                drop(resume);
                drop(wait_for_verification);
                let terminal = terminal_report.try_recv();
                panic!(
                    "publisher did not reach the verified pause within 20s after fixture preparation; \
                     terminal report at cancellation: {terminal:?}"
                );
            }
        }
        // The verified publisher still holds the lock. The checked candidate
        // has no receipt and is not yet selected.
        let candidate = export.join("candidate-2");
        assert!(candidate.join("verified.snapshot").is_file());
        assert!(!candidate.join(MIRROR_FRONTIER_FILE).exists());
        assert!(!export.join("snapshot-2").exists());
        assert_eq!(fs::read(&active).unwrap(), b"1\n");
        assert_eq!(fs::read(&last_good_receipt).unwrap(), receipt_bytes);
        reopened(root, &format!("checked mirror generation=1 tip={TIP_1}"));
        println!("PASS fresh mirror checks authenticated generation 1 while publisher was paused");

        resume.send(()).expect("verified publisher stopped before resume");
        publisher.join().expect("publisher panicked after the verified pause")
            .unwrap_or_else(|error| panic!("publisher failed after resume: {error}"));
    });

    assert!(!export.join("candidate-2").exists());
    assert_eq!(fs::read(&active).unwrap(), b"2\n");
    assert_eq!(fs::read(&last_good_receipt).unwrap(), receipt_bytes);
    assert_eq!(
        fs::metadata(export.join("snapshot-2").join(MIRROR_FRONTIER_FILE)).unwrap().len(),
        32,
    );
    reopened(root, &format!("checked mirror generation=2 tip={TIP_2}"));
    println!("PASS the same publisher resumed and the fresh checks authenticated generation 2");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PauseCancelled {
    ObserverClosed,
    ResumeClosed,
}

impl std::fmt::Display for PauseCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ObserverClosed => "verified pause observer disconnected",
            Self::ResumeClosed => "publisher cancelled before resume",
        })
    }
}

impl std::error::Error for PauseCancelled {}

fn await_publisher_resume(verified: Sender<()>, resume: Receiver<()>) -> super::Result<()> {
    verified.send(()).map_err(|_| PauseCancelled::ObserverClosed)?;
    resume.recv().map_err(|_| PauseCancelled::ResumeClosed)?;
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
enum PublisherExit {
    Returned,
    PublisherError,
    Cancelled(PauseCancelled),
}

#[derive(Debug, Eq, PartialEq)]
struct PublisherTerminal {
    exit: PublisherExit,
    cutoff_observed: bool,
}

impl PublisherTerminal {
    fn sample(result: &super::Result<()>, cutoff: &AtomicBool) -> Self {
        let cutoff_observed = cutoff.load(Ordering::SeqCst);
        let exit = match result {
            Ok(()) => PublisherExit::Returned,
            Err(error) => match error.downcast_ref::<PauseCancelled>() {
                Some(reason) => PublisherExit::Cancelled(*reason),
                None => PublisherExit::PublisherError,
            },
        };
        Self { exit, cutoff_observed }
    }
}

#[test]
fn publisher_terminal_snapshot_distinguishes_error_return_and_missing_report() {
    use std::sync::mpsc::{TryRecvError, channel};

    let cutoff = AtomicBool::new(false);
    let (terminal, report) = channel();
    assert_eq!(report.try_recv(), Err(TryRecvError::Empty));

    let error: super::Result<()> = Err("synthetic publisher error".into());
    terminal.send(PublisherTerminal::sample(&error, &cutoff)).unwrap();
    cutoff.store(true, Ordering::SeqCst);
    assert_eq!(report.try_recv(), Ok(PublisherTerminal {
        exit: PublisherExit::PublisherError,
        cutoff_observed: false,
    }));

    terminal.send(PublisherTerminal::sample(&Ok(()), &cutoff)).unwrap();
    assert_eq!(report.try_recv(), Ok(PublisherTerminal {
        exit: PublisherExit::Returned,
        cutoff_observed: true,
    }));
    drop(terminal);
    assert_eq!(report.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn publisher_cancellation_reports_which_pause_channel_closed() {
    use std::sync::mpsc::channel;

    let cutoff = AtomicBool::new(true);
    let (verified, waiting) = channel();
    let (resume, publisher_resume) = channel();
    drop(resume);
    drop(waiting);
    assert_eq!(
        PublisherTerminal::sample(&await_publisher_resume(verified, publisher_resume), &cutoff),
        PublisherTerminal {
            exit: PublisherExit::Cancelled(PauseCancelled::ObserverClosed),
            cutoff_observed: true,
        },
    );

    let (verified, waiting) = channel();
    let (resume, publisher_resume) = channel();
    drop(resume);
    assert_eq!(
        PublisherTerminal::sample(&await_publisher_resume(verified, publisher_resume), &cutoff),
        PublisherTerminal {
            exit: PublisherExit::Cancelled(PauseCancelled::ResumeClosed),
            cutoff_observed: true,
        },
    );
    assert_eq!(waiting.try_recv(), Ok(()));

    let (verified, waiting) = channel();
    let (resume, publisher_resume) = channel();
    resume.send(()).unwrap();
    assert!(await_publisher_resume(verified, publisher_resume).is_ok());
    assert_eq!(waiting.try_recv(), Ok(()));
}

#[test]
fn p521_competing_publishers_serialize_generation_and_receipt() {
    let fixture = Fixture::new("competing-publication");
    let root = &fixture.0;
    let config = root.join("gitd.conf");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{original}mirror_p521_genesis_tip={TIP_1}\n")).unwrap();
    promote(root, 1);

    let export = root.join("export");
    let active = export.join("active");
    let genesis_receipt = export.join("snapshot-1").join(MIRROR_FRONTIER_FILE);
    let genesis_bytes = fs::read(&genesis_receipt).unwrap();
    std::thread::scope(|scope| {
        let (winner_verified, wait_for_winner) = std::sync::mpsc::channel();
        let (resume, wait_for_resume) = std::sync::mpsc::channel();
        let winner = scope.spawn(move || {
            try_promote_pack_with_verified_hook(root, 2, "initial", move || {
                winner_verified.send(()).unwrap();
                wait_for_resume.recv().unwrap();
            }).unwrap();
        });
        wait_for_winner.recv_timeout(std::time::Duration::from_secs(20)).unwrap();

        let (contended, wait_for_contention) = std::sync::mpsc::channel();
        let competitor = scope.spawn(move || {
            EXPECTED_CONTENTION.with(|signal| {
                assert!(signal.replace(Some(contended)).is_none());
            });
            try_promote_pack(root, 2, "merge").unwrap_err().to_string()
        });
        wait_for_contention.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
        let candidate = export.join("candidate-2");
        assert!(candidate.join("verified.snapshot").is_file());
        assert!(!candidate.join(MIRROR_FRONTIER_FILE).exists());
        assert!(!export.join("snapshot-2").exists());
        assert_eq!(fs::read(&active).unwrap(), b"1\n");
        assert_eq!(fs::read(&genesis_receipt).unwrap(), genesis_bytes);
        println!("PASS authorized competitor met the held publisher lock before staging");

        resume.send(()).unwrap();
        winner.join().unwrap();
        assert_eq!(competitor.join().unwrap(), "generation must advance");
    });

    assert_eq!(fs::read(&active).unwrap(), b"2\n");
    assert!(!export.join("candidate-2").exists());
    assert!(!export.join("pending-2").exists());
    let selected_receipt = export.join("snapshot-2").join(MIRROR_FRONTIER_FILE);
    let selected_bytes = fs::read(&selected_receipt).unwrap();
    reopened(root, &format!("checked mirror generation=2 tip={TIP_1}"));
    println!("PASS stale competitor could not replace generation 2's authenticated receipt");

    try_promote_pack(root, 3, "merge").unwrap();
    assert_eq!(fs::read(&active).unwrap(), b"3\n");
    assert_eq!(fs::read(&genesis_receipt).unwrap(), genesis_bytes);
    assert_eq!(fs::read(&selected_receipt).unwrap(), selected_bytes);
    reopened(root, &format!("checked mirror generation=3 tip={TIP_2}"));
    println!("PASS the competitor's newly signed generation 3 advanced on retry");
}

thread_local! {
    static EXPECTED_CONTENTION: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn observe_publisher_contention(publisher: &fs::File) {
    EXPECTED_CONTENTION.with(|signal| {
        if let Some(signal) = signal.take() {
            assert!(matches!(publisher.try_lock(), Err(fs::TryLockError::WouldBlock)));
            signal.send(()).unwrap();
        }
    });
}

#[test]
fn mirror_check_requires_reviewed_generation_head_and_tip_when_requested() {
    let fixture = Fixture::new("expected-selection");
    let root = &fixture.0;
    let config = root.join("gitd.conf");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{original}mirror_p521_genesis_tip={TIP_1}\n")).unwrap();
    let check = |options: &[&str]| {
        let arguments = ["mrml-gitd", "mirror-check", config.to_str().unwrap()]
            .into_iter()
            .chain(options.iter().copied())
            .map(str::to_owned)
            .collect();
        crate::run_arguments(arguments)
    };

    let probe = |options: &[&str]| {
        let options: Vec<_> = options.iter().copied().map(std::ffi::OsString::from).collect();
        crate::mirror_probe_exit_code(&config, &options)
    };
    assert_eq!(probe(&[]), 1);
    assert_eq!(probe(&["--expect"]), 64);
    assert!(check(&["--expect", "1", HEAD.trim_end(), TIP_1]).is_err());
    promote(root, 1);
    assert_eq!(check(&[]), Ok(()));
    assert_eq!(check(&["--expect", "1", HEAD.trim_end(), TIP_1]), Ok(()));
    assert_eq!(probe(&["--expect", "1", HEAD.trim_end(), TIP_1]), 0);
    for wrong in [
        ["--expect", "01", HEAD.trim_end(), TIP_1],
        ["--expect", "2", HEAD.trim_end(), TIP_1],
        ["--expect", "1", "refs/heads/other", TIP_1],
        ["--expect", "1", HEAD.trim_end(), TIP_2],
    ] {
        assert!(check(&wrong).is_err());
    }

    promote(root, 2);
    let export = root.join("export");
    let active = export.join("active");
    let receipt = export.join("snapshot-2").join(MIRROR_FRONTIER_FILE);
    let receipt_bytes = fs::read(&receipt).unwrap();
    assert!(check(&["--expect", "1", HEAD.trim_end(), TIP_1]).is_err());
    assert_eq!(check(&["--expect", "2", HEAD.trim_end(), TIP_2]), Ok(()));
    assert_eq!(probe(&["--expect", "1", HEAD.trim_end(), TIP_1]), 2);
    assert_eq!(probe(&["--expect", "2", HEAD.trim_end(), TIP_2]), 0);
    assert_eq!(fs::read(active).unwrap(), b"2\n");
    assert_eq!(fs::read(receipt).unwrap(), receipt_bytes);
    println!("PASS wrong or stale operator expectations refused; verified active receipt remained intact");
}

fn check_policy_mismatches(root: &Path) {
    let config = root.join("gitd.conf");
    let original = fs::read_to_string(&config).unwrap();
    let export = root.join("export");
    let receipt = export.join("snapshot-2").join(MIRROR_FRONTIER_FILE);
    let original_receipt = fs::read(&receipt).unwrap();

    fs::write(&config, original.replace("sha256_mirror=owner/mirror", "sha256_mirror=owner/other")).unwrap();
    reopened(root, "refused mirror reopen: invalid snapshot provenance");

    // A SHA-1 configuration cannot carry the P-521 policy. A plain SHA-1
    // binding still refuses the selected SHA-256 provenance.
    let sha1 = original.lines().filter(|line| {
        !line.starts_with("mirror_p521_") && !line.starts_with("mirror_frontier_key=")
    }).collect::<Vec<_>>().join("\n").replace("sha256_mirror=", "sha1_mirror=");
    fs::write(&config, sha1).unwrap();
    reopened(root, "refused mirror reopen: invalid snapshot provenance");

    fs::write(&config, original.replace(&digest(PUBLIC_KEY.as_bytes()), &digest(OTHER_PUBLIC_KEY.as_bytes()))
        .replace("commit.pub", "other.pub")).unwrap();
    reopened(root, "refused mirror reopen: P-521 frontier authentication failed");

    fs::write(&config, original).unwrap();
    fs::remove_file(&receipt).unwrap();
    reopened(root, "refused mirror reopen: missing authenticated P-521 frontier");
    assert_eq!(fs::read_to_string(export.join("active")).unwrap(), "2\n");
    fs::write(&receipt, [0; 32]).unwrap();
    reopened(root, "refused mirror reopen: P-521 frontier authentication failed");
    fs::write(&receipt, original_receipt).unwrap();
    reopened(root, &format!("checked mirror generation=2 tip={TIP_2}"));
}

fn configuration(root: &Path) -> GitdConfig {
    load_gitd_config(&root.join("gitd.conf")).unwrap()
}

fn promote(root: &Path, generation: u64) {
    try_promote(root, generation).unwrap();
}

fn try_promote(root: &Path, generation: u64) -> super::Result<()> {
    try_promote_pack(root, generation, if generation == 1 { "initial" } else { "merge" })
}

fn try_promote_pack(root: &Path, generation: u64, input: &str) -> super::Result<()> {
    try_promote_pack_with_verified_hook(root, generation, input, || {})
}

fn try_promote_pack_with_verified_hook(
    root: &Path,
    generation: u64,
    input: &str,
    after_verification: impl FnOnce(),
) -> super::Result<()> {
    let config = configuration(root);
    let input = root.join(input);
    let public_key = prepare_fixture_pack(generation, &input);
    promote_prepared_fixture(&config, generation, &input, &public_key, || {
        after_verification();
        Ok(())
    })
}

fn prepare_fixture_pack(generation: u64, input: &Path) -> Vec<u8> {
    let pack = input.join("pack");
    let refs = input.join("refs");
    let now = mrml_runtime::unix_time_seconds().unwrap() - 1;
    let signer = synthetic_publisher();
    let signed = transcript(
        REPOSITORY, ObjectFormat::Sha256, generation, &fs::read(&pack).unwrap(),
        &fs::read_to_string(&refs).unwrap(), HEAD,
    );
    let sig = input.join("signature");
    let mut signature = vec![0; MAX_OPENPGP_SIGNATURE_BYTES];
    let length = sign_detached_v6_ascii_with_salt(
        &signer, signed.as_bytes(), DigestAlgorithm::Sha256, now, &[8; 16], &mut signature,
    ).unwrap();
    fs::write(&sig, &signature[..length]).unwrap();
    publisher_public_key()
}

fn promote_prepared_fixture(
    config: &GitdConfig,
    generation: u64,
    input: &Path,
    public_key: &[u8],
    after_verification: impl FnOnce() -> super::Result<()>,
) -> super::Result<()> {
    let (identity, export, format) = config.mirror.as_ref().unwrap();
    ingest(
        export, identity.as_str(), *format, generation,
        &input.join("pack"), &input.join("refs"), &input.join("head"),
        public_key, &input.join("signature"),
        |active, next, candidate, statement| {
            let receipt = verify_mirror_commit_transition(config, active, next, candidate, statement)?;
            assert!(receipt.is_some(), "fixture requires P-521 admission");
            after_verification()?;
            Ok(receipt)
        },
    )
}

fn synthetic_publisher() -> SigningKeyV6 {
    SigningKeyV6::from_seed([7; 32], 1_700_000_000).unwrap()
}

fn publisher_public_key() -> Vec<u8> {
    let mut public = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let length = synthetic_publisher().public_key().encode_ascii(&mut public).unwrap();
    public.truncate(length);
    public
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Fixture(PathBuf);

impl Fixture {
    fn new(stage: &str) -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "mrml-gitd-mirror-recovery-{}-{stage}", std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self(root);
        let root = &fixture.0;
        let metadata = fs::metadata(root).unwrap();
        for directory in ["export", "initial", "merge", "policies"] {
            fs::DirBuilder::new().mode(0o700).create(root.join(directory)).unwrap();
        }
        for (name, bytes, mode) in [
            ("commit.pub", PUBLIC_KEY.as_bytes(), 0o444),
            ("other.pub", OTHER_PUBLIC_KEY.as_bytes(), 0o444),
            ("frontier.key", &[0x5a; 32][..], 0o400),
            ("policies/repositories.v1", REPOSITORIES.as_bytes(), 0o444),
            ("policies/profiles.v1", PROFILES.as_bytes(), 0o444),
        ] {
            let path = root.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        for (name, encoded, refs) in [
            ("initial", INITIAL_PACK, format!("refs/heads/main {TIP_1}\n")),
            ("merge", MERGE_PACK, format!("refs/heads/main {TIP_2}\nrefs/tags/release {REF_TAG}\n")),
        ] {
            let directory = root.join(name);
            let pack: Vec<_> = encoded.as_bytes().chunks_exact(2).map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
            }).collect();
            fs::write(directory.join("pack"), pack).unwrap();
            fs::write(directory.join("refs"), refs).unwrap();
            fs::write(directory.join("head"), HEAD).unwrap();
        }
        let config = CONFIG
            .replace("{root}", root.to_str().unwrap())
            .replace("{uid}", &metadata.uid().to_string())
            .replace("{gid}", &metadata.gid().to_string())
            .replace("{snapshot_pin}", &digest(&publisher_public_key()))
            .replace("{commit_pin}", COMMIT_PIN)
            .replace("{profile_pin}", &digest(PROFILES.as_bytes()))
            .replace("{repo_pin}", &digest(REPOSITORIES.as_bytes()));
        fs::write(root.join("gitd.conf"), config).unwrap();
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const REPOSITORIES: &str = "version=1\nrepository=owner/mirror|private|1|1|1\nrepository=owner/other|private|1|1|1\n";
const PROFILES: &str = "version=1\nprofile=private|private|16777216\n";
const CONFIG: &str = "\
version=1
server_name=git.example.invalid
listen_port=8443
repository_root={root}/repos
state_root={root}/state
quarantine_root={root}/quarantine
cache_root={root}/cache
receipt_root={root}/receipts
policy_root={root}/policies
repository_catalog={root}/policies/repositories.v1
repository_catalog_sha256={repo_pin}
profile_catalog={root}/policies/profiles.v1
profile_catalog_sha256={profile_pin}
token_records={root}/state/tokens.v1
token_pepper=/run/secrets/gitd-token-pepper
quic_retry_key=/run/secrets/gitd-quic-retry-key
quic_retry_generation=1
authority_socket=/run/mrml/git-authority/authority.sock
certd_socket=/run/mrml/certd-gitd/certd.sock
authority_capability=/run/secrets/git-authority-channel
certd_capability=/run/secrets/certd-gitd-channel
gitd_uid={uid}
gitd_gid={gid}
authority_uid=21002
authority_gid=21002
certd_uid=21003
certd_gid=21003
next_authority_request_id=7
next_certd_request_id=11
max_connections=4096
max_uploads=128
max_receives=16
max_body_bytes=8589934592
minimum_free_space_bytes=42949672960
drain_seconds=30
sha256_mirror=owner/mirror|{root}/export
mirror_key_sha256={snapshot_pin}
mirror_p521_key={root}/commit.pub
mirror_p521_key_sha256={commit_pin}
mirror_frontier_key={root}/frontier.key
";


// Public-only stock Git fixture from the reviewed SHA-256 admission run.
const PUBLIC_KEY: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEKo2Jm1C2Ym3l1uWqUub/5/AJiqCUfbOYeGwrj5pXaPig2veR0fdu91wpsiGQpcE48EFg98JOKxi6jM1oj+B5BzQFRPHSYM7+2eZNk5kYeyW8f5EAs3y4wzBMlbU9SW2uJCczuOygI6e4KUKL8Z8bF5qZbStq1qmHkjECw63ZET0pepw==\n";
const OTHER_PUBLIC_KEY: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACwuZExRnAYa6tamEM08XxysopuSBTVfpWq068pfPIj57cUA0ae7rqT/SvfZeNM63WrkqImiTFoJJElaRUjZWKBwwDrFTH9WJObVCU/ewo9J70OXtaGfcwHpvDdc3tuv61n1CCS1eLPSSN66eqadCZ/PENkjeKTb1AjZSIoBmPRhGPBWw==\n";
const INITIAL_PACK: &str = concat!(
    "5041434b00000002000000029731789c9d52d98e9b500c7de72b788fa6e1021782545525844908cb242c03e48d0b9725",
    "4020ecf0f50d53a952a53ef548b68ead63cbb6dc3518931c8e81805840d330840c27c42004141bb130da453b88e34040",
    "14e411641060118b0424304214f16c84c3979e0644d07769d590efd9d4f50d26bfc7bfc94f3c05655de06fd963088a2c",
    "fa41025ee02940513c4dbe510c431161559659d7e1ff2a4eeaa4cd92b7360d68c8916f2bf6f2513148cb3a9196723444",
    "db31e5af3c413ac0501caa38892bae2f53c795d937d7c8435aee423a4df50cf4816750e1c199f55523a67fc7caab8f2c",
    "5e9f77bf448e76cb10f65c18d4161cb68f9d58aad5d9145a98b248ea2f6511551bf51008f0640a34cf7852392b37a918",
    "edfb782548f7c08c39db1cb5a7beb8d9853de52743fc9477d1395906fe0673da2ecd943fa3699b5fa525d6ee075d9e3f",
    "3b1b9c51c0e6e7e583e5559120ef359fd4d76a981e53ebbd0ed6a974e33e7d6ce957edd044b979b10aeef1b5351dd591",
    "f807c77563c396e73520c87a3dc7de287cda5c7c0b2cc1519e3517d621638e86ad4cabeabe3a59d957091e4a09727578",
    "d1c46e1a362577e7a426f76f0459c1d66babf29c34fd4d6fd45839294bee835bffa81d96722344a92270b394ad2dfff3",
    "e0b4f1b028107b9746e5e8641d4112ad272448f010b48fe0fd19a36d6ea43b33c4198536c25145de196d95481eda11b7",
    "fd69d82cefbbd47fe2654eb6ed7ed4b663a71aa11bce7accbdfaf01f0b02199486a011244cfc7e13d938fceb4988ec91",
    "75595010bf006d61f7c620789c0300000000016f9dad94756604bbf3c63f4e01a3992c146743a1f24225d2146dbd4f1a",
    "8f785f",
);
const MERGE_PACK: &str = concat!(
    "5041434b00000002000000069d3b789c9d535dafa23a147de757f06eceb5a52dd0647233281c0514f1ebf8f1d62f1415",
    "5004157ffdc09c64929bccd3dd49dbbd9bb557ba7656ab5229dd5409a41c43c320822093265040802526d296365109a3",
    "1c108b13c421e698534e1195d2c25289166f40edca4a95573a3119a5d464899950863004962236b2a8c5458213454c04",
    "b984145a14da00a0841998b718c518924800f487070b61d888991621963013206dc800a280619230ce09b44cc3a0dc00",
    "402913038184221c4a9460022c24345657c7a2d43fd35755974aff917c273fd58b65d78bfa27cd1fec92ca7ff5f62916",
    "80a06dd23f004240134596a555a5fe57f3e17ab8a7878ffb9119c4d43fba1878233fd297cbb1bef44791b35a2fbcdff7",
    "9abe8691bf0697b1d3c5bc5de1b3cb56fb4d7416865709e3789ca6b066db080877dd4c3b8c73fc6fedb73c9e33bf9d76",
    "195f4ff62957db0d61d72579f473dbc9c22258d03b39623eace3ec228b5ee8324ac60b6a58683bcc1a7f3fbc3c57a7e7",
    "5cd3372e7a9e71399adca6ef4d1ae3f1791c395f9e2d83c3fb61edc9d958658ba315f057ff3c1fbe93c9c99d7acd57b5",
    "820167f81cbc67d80a1d4d3f5dadc3755e3c5ef9ebbe6d07568546b9b9edd4723a9fb8a53c2fe2e5c5cc7fab36e4553a",
    "7f62d4298e565ed3159a7eedc631882e3b63f1de2de19b8dbc66b221578116cf68e5bf3ad4a9db3c7ff019242750a788",
    "de9c78130f5db82ed4ec14ce42a8e9657c7fb05ddab3caa117d567c75df47b6fbbe2bd66ba8c7dcfdccf6a990597d27b",
    "f6fac23b544ecf8a77c5c07f9d2aafa31f0c1d16f4353d7c3d57fe763e0e1a29479557bbc9f8b3bf44eb1edb657355e1",
    "4d2253c8874d1126f98cbf8da6acb3d20e6303ba7531fe625fe127f25a5d054f647c9b8bdbf396ee77dab74dbcc8fd9b",
    "49b4d64eb9927ac6d25c67b9d4ef4a14edf1fd4fb45f1f95261bc80a789c25cc4b0e02210c00d03da7e80534309d4049",
    "8c71e53d0ab413ccfc8268f4f66adcbdd5dbd24d72078a1a49d0170d1e3545d201432a5eb36221557105a99057196388",
    "899512bbc15276c8a3cfc1f4f72e90b765a9dd749ea0c92c7c979f276970adaffe680227fde3222f5ef6598e757df25c",
    "cb195c88c13a6bc308078b688dd95aa92bb7377c0ff30190653555f21189f98e36df763fb98f237bd6fcf3d8ffe1d38d",
    "86fe4979baf8ba1208c13a46c7789c05c14b4e83400000d018a3265c42f62c18e6cb242e1c5afc602bb56d6ced6e0666",
    "5ab4032df443dde8114c3c8907f018ee3c8447f0bdefb3dfd38ffe2533200811a14c19ce390d210780e3306706116c32",
    "0a50982bc088845406521a0cb9341926da6444aa107dfdfc1dbd09643787590fa24365775b314e37c346d3c46b0ec071",
    "eded7816b6db08f693d7b2b02f0aecd3ded2f3cbb69ab4669c4f06c1688d555c54abf8aa78e4fbbbb99425a131e2d358",
    "081175c4880e1d97ebb64e6fa611ac6b95624d96bb085aeb95757c91f87eb16089b29a75826555e645a6e7d798c4227f",
    "1ef41a32234ffe70d31da40dd38ebb80d307dab5ab7e1b79f7f0f3fdf8fcc4caa274fe014c1a566af80d56a9996af6f9",
    "a34107e583797bcf4fe5631bd1917918003fa24b07eeaa3d3c03789c05c1515282400000d0619afce012f1df0742b1e2",
    "8c3fbbb808b284b942d61fb82be0a20d1048fc78059d4ed20dea1e9ea5e9bdebe03a38ff48fae57722e9df7f27e984e0",
    "b058aa3dfd689a9598d3a6ec7521bcd2da669dac189ba275bddaddb288cc7d631583b675fc87b4222e3d64d3ccd17211",
    "30d32d8feb448f86214e71a7851d626fe9e1082144160cad4456f21238bbc0ffcc4d3c0636874ff76985f7c85cf089fd",
    "ee65afdc20784977515c4d37643ddbab287eecf32099d5dc67a0d7d4808ec1f38bac50bb226454e0054dc4087c993777",
    "b775ceb8fc0fb9a74739ff0d89f98e36df763fb98f237bd6fcf3d8ffe1d38d86fe4979baf8ba1208c13a46c7789cdbcb",
    "3e9d6d82dbc46b468c469339196d188d36bb313630d6e7a7a796e53a9b9a152407f83896549469e79a65993917654746",
    "7129e49b164714e7e77aa5179546f91679a7797a785665471a4695e615849a1884a72419783b1a8667669814044786b9",
    "8416a79555799aa6460414799b19a53b3a3a3a393b06179a722918e659faf827ba15a625e967fb65580425a7661a2469",
    "5bba7b2745587b25e97ba6b8961597a716977a946957b959644416a65655a6eb173b95fbe8979778fb25872757faa699",
    "010d32f7af4a32cc34752e4b2cb2744e9ddcc02ccf91999759929998c3050024da494d20789c03000000000128b4366c",
    "37ed1185f7be5f124fcbe3bb05d339ec68680e11b882a056d63c87b6",
);
