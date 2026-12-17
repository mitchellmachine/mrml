//! Test-only HTTP-01 restart policy over the hosted durable store.

use mrml_acme::{ChallengeKind, PublicationReceipt};
use mrml_certificate::{
    DurableNamespace, DurableObjectId, DurableRecord, DurableRecordKind, DurableStateStore,
    HmacSha256DurableAuthenticator, HostedDurableStateStore, MAX_DURABLE_RECORD_BYTES,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::{fs::DirBuilderExt, process::ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const MARKER: &[u8] = b"MRML synthetic HTTP-01 restart fixture\n";
const NAMESPACE: DurableNamespace = DurableNamespace::PublicState;
const OBJECT: DurableObjectId = DurableObjectId(*b"http01-restart01");
const RECEIPT: PublicationReceipt = PublicationReceipt {
    challenge_generation: 3,
    publisher_generation: 7,
    binding_digest: [0x5a; 32],
    kind: ChallengeKind::Http01,
};
const IN_FLIGHT: u8 = 1;
const RETIRED: u8 = 2;

fn authenticator() -> HmacSha256DurableAuthenticator {
    // The public [0x11; 32] vector in certificate/src/keyed_authenticator.rs.
    HmacSha256DurableAuthenticator::new([0x11; 32])
}

fn payload(receipt: PublicationReceipt, state: u8) -> [u8; 49] {
    assert!(receipt.kind == ChallengeKind::Http01);
    let mut bytes = [0; 49];
    bytes[..8].copy_from_slice(&receipt.challenge_generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&receipt.publisher_generation.to_be_bytes());
    bytes[16..48].copy_from_slice(&receipt.binding_digest);
    bytes[48] = state;
    bytes
}

fn open_fixture(path: &Path) -> HostedDurableStateStore {
    assert_eq!(fs::read(path.join("fixture-only")).unwrap(), MARKER);
    HostedDurableStateStore::open(path).unwrap()
}

#[derive(Debug, Eq, PartialEq)]
enum RestartDecision {
    Missing,
    StaleGeneration,
    DifferentReceipt,
    NeedsReconciliation,
    Retired,
}

fn restart_decision(path: &Path, expected: PublicationReceipt) -> RestartDecision {
    // A real caller would need independently authenticated current policy.
    // The expected receipt here is a synthetic input from outside the store.
    assert!(expected.kind == ChallengeKind::Http01);
    let store = open_fixture(path);
    let mut encoded = [0; MAX_DURABLE_RECORD_BYTES];
    let Some(length) = store
        .load_authoritative(NAMESPACE, OBJECT, &mut encoded)
        .unwrap()
    else {
        return RestartDecision::Missing;
    };
    let record = DurableRecord::decode(&encoded[..length], &mut authenticator()).unwrap();
    assert!(record.kind == DurableRecordKind::Challenge);
    assert!(record.object == OBJECT);
    let (state, actual_binding) = record.payload().split_last().unwrap();
    assert_eq!(actual_binding.len(), 48);
    let expected_binding = payload(expected, *state);
    if actual_binding[8..16] != expected_binding[8..16] {
        return RestartDecision::StaleGeneration;
    }
    if actual_binding != &expected_binding[..48] {
        return RestartDecision::DifferentReceipt;
    }
    match *state {
        IN_FLIGHT => RestartDecision::NeedsReconciliation,
        RETIRED => RestartDecision::Retired,
        _ => panic!("unexpected fixture state"),
    }
}

fn writer(path: &Path, step: &str) {
    let (previous, state, commit) = match step {
        "activation-intent" => (0, IN_FLIGHT, true),
        "retirement-prepared" => (1, RETIRED, false),
        // Synthetic independent confirmation of retirement, supplied by the test.
        "retirement-confirmed" => (1, RETIRED, true),
        _ => panic!("unknown fixture step"),
    };
    let mut store = open_fixture(path);
    let record = DurableRecord::prepare(
        NAMESPACE,
        DurableRecordKind::Challenge,
        OBJECT,
        previous,
        &payload(RECEIPT, state),
        &mut authenticator(),
    )
    .unwrap();
    let prepared = store.prepare(&record).unwrap();
    if commit {
        store.commit(prepared).unwrap();
    }
    println!("synchronized {step}");
    std::io::stdout().flush().unwrap();
    // The parent kills this writer while the store is still live.
    std::thread::sleep(Duration::from_secs(15));
    panic!("fixture writer was not terminated by the parent");
}

fn stop_writer(path: &Path, step: &str) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--fixture-writer")
        .arg(path)
        .arg(step)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut marker = String::new();
    let received = BufReader::new(child.stdout.take().unwrap()).read_line(&mut marker);
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    received.unwrap();
    assert_eq!(marker.trim_end(), format!("synchronized {step}"));
    println!("{step}: writer terminated at the synchronized boundary");
}

fn exercise(root: &Path) {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    fs::write(root.join("fixture-only"), MARKER).unwrap();
    assert_eq!(restart_decision(root, RECEIPT), RestartDecision::Missing);

    stop_writer(root, "activation-intent");
    assert_eq!(
        restart_decision(root, RECEIPT),
        RestartDecision::NeedsReconciliation
    );
    let newer_policy = PublicationReceipt {
        publisher_generation: 8,
        ..RECEIPT
    };
    assert_eq!(
        restart_decision(root, newer_policy),
        RestartDecision::StaleGeneration
    );
    let other_binding = PublicationReceipt {
        binding_digest: [0xa5; 32],
        ..RECEIPT
    };
    assert_eq!(
        restart_decision(root, other_binding),
        RestartDecision::DifferentReceipt
    );
    println!("restart refused unresolved activation, stale policy, and a different binding");

    stop_writer(root, "retirement-prepared");
    assert_eq!(
        restart_decision(root, RECEIPT),
        RestartDecision::NeedsReconciliation
    );
    println!("interrupted retirement preparation did not resolve the activation");

    stop_writer(root, "retirement-confirmed");
    assert_eq!(restart_decision(root, RECEIPT), RestartDecision::Retired);
    assert_eq!(
        restart_decision(root, newer_policy),
        RestartDecision::StaleGeneration
    );
    println!("restart found exact confirmed retirement and still refused stale policy");
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [path] => exercise(Path::new(path)),
        [mode, path, step] if mode == "--fixture-writer" => {
            writer(Path::new(path), step.to_str().unwrap());
        }
        _ => panic!("usage: acme-http01-restart-fixture NEW_TEST_DIRECTORY"),
    }
}
