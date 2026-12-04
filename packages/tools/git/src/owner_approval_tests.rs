//! In-process, inert owner-approval fixture. Run with rustc --test.
//! Scope IDs stand for independently pinned fixture inputs. The private Arc
//! identities model a supervisor-owned issuer and a fresh broker challenge;
//! neither is a wire credential or an admission path for the signing agent.
extern crate std;
use self::std::{string::String, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    DualSignCommit,
    Inspect,
}

#[derive(Clone, PartialEq, Eq)]
struct Request {
    repo: [u8; 32],
    target_ref: String,
    signing_identity: [u8; 32],
    operation: Operation,
    max_bytes: usize,
    expires_at: u64,
}

struct Issuer {
    identity: Arc<()>,
    approved: Request,
    session: LogonScope,
    nonce: [u8; 32],
}

struct Approval {
    issuer: Arc<()>,
    challenge: Arc<()>,
    scope: Request,
    binding: [u8; 32],
}

impl Issuer {
    fn approve(&self, challenge: &Arc<()>, request: &Request, now: u64) -> Option<Approval> {
        if request != &self.approved || now >= request.expires_at {
            return None;
        }
        Some(Approval {
            issuer: self.identity.clone(),
            challenge: challenge.clone(),
            scope: request.clone(),
            binding: session_binding(request, &self.nonce, &self.session)?,
        })
    }
}

struct Broker {
    pinned_issuer: Arc<()>,
    receipt_key: [u8; 32],
    pending: Option<Arc<()>>,
    expected: Request,
    session: LogonScope,
    nonce: [u8; 32],
}

impl Broker {
    fn redeem(&mut self, approval: &Approval, bytes: usize, now: u64) -> bool {
        let Some(challenge) = &self.pending else {
            return false;
        };
        if !Arc::ptr_eq(challenge, &approval.challenge)
            || !Arc::ptr_eq(&self.pinned_issuer, &approval.issuer)
            || session_binding(&self.expected, &self.nonce, &self.session) != Some(approval.binding)
            || self.expected != approval.scope
            || bytes == 0
            || bytes > self.expected.max_bytes
            || now >= self.expected.expires_at
        {
            return false;
        }
        self.pending.take();
        true
    }
}

fn fixture() -> (Issuer, Broker) {
    let approved = Request {
        repo: [1; 32],
        target_ref: "refs/heads/fixture".into(),
        signing_identity: [2; 32],
        operation: Operation::DualSignCommit,
        max_bytes: 128,
        expires_at: 100,
    };
    let issuer = Issuer {
        identity: Arc::new(()),
        approved,
        session: LogonScope {
            sid_digest: [7; 32],
            authentication_luid: 91,
            terminal_session: 2,
        },
        nonce: [8; 32],
    };
    let broker = Broker {
        pinned_issuer: issuer.identity.clone(),
        receipt_key: mrml_crypto::ed25519_public(&FIXTURE_APPROVAL_SEED),
        expected: issuer.approved.clone(),
        session: issuer.session,
        nonce: issuer.nonce,
        pending: Some(Arc::new(())),
    };
    (issuer, broker)
}

#[test]
fn exact_request_redeems_once_even_with_two_approvals() {
    let (issuer, mut broker) = fixture();
    let issue = || {
        issuer
            .approve(broker.pending.as_ref().unwrap(), &broker.expected, 98)
            .unwrap()
    };
    let (first, second) = (issue(), issue());
    assert!(broker.redeem(&first, 128, 99));
    assert!(!broker.redeem(&first, 1, 99));
    assert!(!broker.redeem(&second, 1, 99));
}

#[test]
fn owner_checks_every_requested_field() {
    let (issuer, broker) = fixture();
    let mutations: &[fn(&mut Request)] = &[
        |r| r.repo[0] += 1,
        |r| r.target_ref.push('x'),
        |r| r.signing_identity[0] += 1,
        |r| r.operation = Operation::Inspect,
        |r| r.max_bytes += 1,
        |r| r.expires_at += 1,
    ];
    for change in mutations {
        let mut request = broker.expected.clone();
        change(&mut request);
        assert!(
            issuer
                .approve(broker.pending.as_ref().unwrap(), &request, 1)
                .is_none()
        );
    }
}

#[test]
fn broker_checks_issuer_challenge_scope_and_limits() {
    let (issuer, mut broker) = fixture();
    let (other, _) = fixture();
    let challenge = broker.pending.as_ref().unwrap().clone();
    let wrong = other.approve(&challenge, &broker.expected, 1).unwrap();
    assert!(!broker.redeem(&wrong, 10, 2));
    let stale = issuer.approve(&Arc::new(()), &broker.expected, 1).unwrap();
    assert!(!broker.redeem(&stale, 10, 2));
    assert!(issuer.approve(&challenge, &broker.expected, 100).is_none());
    let valid = issuer.approve(&challenge, &broker.expected, 1).unwrap();
    assert!(!broker.redeem(&valid, 0, 2));
    assert!(!broker.redeem(&valid, 129, 2));
    assert!(!broker.redeem(&valid, 10, 100));
    broker.expected.target_ref.push('x');
    assert!(!broker.redeem(&valid, 10, 2));
}

// The display itself is the canonical payload. This closed fixture alphabet
// excludes separators, line breaks and invisible characters. The audit receipt
// encoder has a different purpose/domain and cannot identify this transcript.
fn consent_display(request: &Request) -> Option<String> {
    let name = request.target_ref.strip_prefix("refs/heads/")?;
    if name.is_empty()
        || request.target_ref.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let hex = |id: &[u8; 32]| {
        id.iter()
            .map(|b| std::format!("{b:02x}"))
            .collect::<String>()
    };
    let operation = match request.operation {
        Operation::DualSignCommit => "dual-sign-commit",
        Operation::Inspect => "inspect",
    };
    Some(std::format!(
        "Repository ID: {}\nRef: {}\nOperation: {}\nSigning pair ID: {}\nMaximum bytes: {}\nUses: 1\nExpiry (Unix seconds): {}\n",
        hex(&request.repo),
        request.target_ref,
        operation,
        hex(&request.signing_identity),
        request.max_bytes,
        request.expires_at
    ))
}

fn consent_transcript(
    request: &Request,
    broker_challenge: &[u8; 32],
) -> Option<(String, [u8; 32])> {
    let display = consent_display(request)?;
    let mut hash = mrml_crypto::Sha256::new();
    hash.update(b"MRML-Git-Fixture-Consent-v1\0");
    hash.update(broker_challenge);
    hash.update(&u16::try_from(display.len()).ok()?.to_be_bytes());
    hash.update(display.as_bytes());
    Some((display, hash.finalize()))
}

#[test]
fn consent_transcript_binds_every_display_field_and_challenge() {
    let (_, broker) = fixture();
    let request = &broker.expected;
    let challenge = [3; 32];
    let original = consent_transcript(request, &challenge).unwrap();
    assert_eq!(
        original.0,
        std::format!(
            "Repository ID: {}\nRef: refs/heads/fixture\nOperation: dual-sign-commit\nSigning pair ID: {}\nMaximum bytes: 128\nUses: 1\nExpiry (Unix seconds): 100\n",
            "01".repeat(32),
            "02".repeat(32)
        )
    );
    let changes: &[fn(&mut Request)] = &[
        |r| r.repo[31] ^= 1,
        |r| r.target_ref.push('A'),
        |r| r.operation = Operation::Inspect,
        |r| r.signing_identity[31] ^= 1,
        |r| r.max_bytes += 1,
        |r| r.expires_at += 1,
    ];
    for change in changes {
        let mut changed = request.clone();
        change(&mut changed);
        let other = consent_transcript(&changed, &challenge).unwrap();
        assert_ne!(original.0, other.0);
        assert_ne!(original.1, other.1);
    }
    let renewed = consent_transcript(request, &[4; 32]).unwrap();
    assert_eq!(original.0, renewed.0);
    assert_ne!(original.1, renewed.1);
    // Digest binding detects stale challenges. The existing Broker test
    // enforces one-use consumption; a public digest alone grants no authority.
}

#[test]
fn consent_display_refuses_ambiguous_or_oversized_refs() {
    let (_, broker) = fixture();
    let mut request = broker.expected;
    request.target_ref = std::format!("refs/heads/{}", "a".repeat(117));
    assert!(consent_display(&request).is_some());
    request.target_ref.push('a');
    assert!(consent_display(&request).is_none());
    for name in [
        "refs/heads/",
        "refs/heads/a\nUses: 2",
        "refs/heads/a\u{202e}",
        "HEAD",
    ] {
        request.target_ref = name.into();
        assert!(consent_display(&request).is_none());
    }
}

// Private issuer integration prerequisite. Both sides compute this binding from
// their independently held request and token context. Matching it is evidence
// of scope only. Owner authentication must precede consumption.
#[derive(Clone, Copy)]
struct LogonScope {
    sid_digest: [u8; 32],
    authentication_luid: u64,
    terminal_session: u32,
}

fn session_binding(
    request: &Request,
    challenge: &[u8; 32],
    session: &LogonScope,
) -> Option<[u8; 32]> {
    let (_, transcript) = consent_transcript(request, challenge)?;
    let mut hash = mrml_crypto::Sha256::new();
    hash.update(b"MRML-Git-Fixture-Session-Binding-v1\0");
    hash.update(&transcript);
    hash.update(&session.sid_digest);
    hash.update(&session.authentication_luid.to_be_bytes());
    hash.update(&session.terminal_session.to_be_bytes());
    Some(hash.finalize())
}

#[test]
fn broker_and_issuer_must_bind_the_same_logon_before_redemption() {
    let (issuer, mut broker) = fixture();
    let approval = issuer
        .approve(broker.pending.as_ref().unwrap(), &broker.expected, 98)
        .unwrap();
    for other in [
        LogonScope {
            sid_digest: [6; 32],
            ..issuer.session
        },
        LogonScope {
            authentication_luid: 92,
            ..issuer.session
        },
        LogonScope {
            terminal_session: 1,
            ..issuer.session
        },
    ] {
        broker.session = other;
        assert!(!broker.redeem(&approval, 1, 99));
    }
    broker.session = issuer.session;
    broker.nonce[0] ^= 1;
    assert!(!broker.redeem(&approval, 1, 99));
    broker.nonce = issuer.nonce;
    assert!(broker.redeem(&approval, 1, 99));
    assert!(!broker.redeem(&approval, 1, 99));
}

// Public deterministic fixture material, separate from Git signing identities.
const FIXTURE_APPROVAL_SEED: [u8; 32] = [43; 32];
const RECEIPT_DOMAIN: &[u8] = b"MRML-Git-Fixture-Display-Confirmed-v1\0";

impl Broker {
    // The only wire form is domain || session_binding || Ed25519 signature.
    // The signature covers the first two fields. The broker supplies its own
    // issuer pin, expected scope, pending challenge and clock.
    fn redeem_receipt(&mut self, wire: &[u8], bytes: usize, now: u64) -> bool {
        let signed_len = RECEIPT_DOMAIN.len() + 32;
        if self.pending.is_none()
            || now >= self.expected.expires_at
            || bytes == 0
            || bytes > self.expected.max_bytes
            || wire.len() != signed_len + 64
            || !wire.starts_with(RECEIPT_DOMAIN)
        {
            return false;
        }
        let (signed, tail) = wire.split_at(signed_len);
        let Some(expected) = session_binding(&self.expected, &self.nonce, &self.session) else {
            return false;
        };
        let Ok(signature) = tail.try_into() else {
            return false;
        };
        if signed[RECEIPT_DOMAIN.len()..] != expected
            || !mrml_crypto::ed25519_verify(&self.receipt_key, signed, signature)
        {
            return false;
        }
        self.pending.take();
        true
    }

    fn cancel_pending(&mut self) {
        self.pending.take();
    }
}

fn fixture_receipt(issuer: &Issuer, seed: &[u8; 32]) -> std::vec::Vec<u8> {
    let mut wire = RECEIPT_DOMAIN.to_vec();
    wire.extend(session_binding(&issuer.approved, &issuer.nonce, &issuer.session).unwrap());
    wire.extend(mrml_crypto::ed25519_sign(seed, &wire));
    wire
}

#[test]
fn signed_display_receipt_checks_pin_frame_scope_and_single_use() {
    let (mut issuer, mut broker) = fixture();
    let valid = fixture_receipt(&issuer, &FIXTURE_APPROVAL_SEED);
    assert!(!broker.redeem_receipt(&[], 1, 99));
    assert!(!broker.redeem_receipt(&valid[..valid.len() - 1], 1, 99));
    let mut altered = valid.clone();
    altered.push(0);
    assert!(!broker.redeem_receipt(&altered, 1, 99));
    for pos in [0, RECEIPT_DOMAIN.len(), valid.len() - 1] {
        let mut altered = valid.clone();
        altered[pos] ^= 1;
        assert!(!broker.redeem_receipt(&altered, 1, 99));
    }
    assert!(!broker.redeem_receipt(&fixture_receipt(&issuer, &[44; 32]), 1, 99));
    issuer.approved.target_ref.push('X');
    assert!(!broker.redeem_receipt(&fixture_receipt(&issuer, &FIXTURE_APPROVAL_SEED), 1, 99));
    broker.session.authentication_luid += 1;
    assert!(!broker.redeem_receipt(&valid, 1, 99));
    broker.session.authentication_luid -= 1;
    broker.nonce[0] ^= 1;
    assert!(!broker.redeem_receipt(&valid, 1, 99));
    broker.nonce[0] ^= 1;
    assert!(!broker.redeem_receipt(&valid, 129, 99));
    assert!(broker.redeem_receipt(&valid, 128, 99));
    assert!(!broker.redeem_receipt(&valid, 128, 99));
}

#[test]
fn cancelled_or_expired_display_receipt_cannot_redeem() {
    let (issuer, mut broker) = fixture();
    let valid = fixture_receipt(&issuer, &FIXTURE_APPROVAL_SEED);
    assert!(!broker.redeem_receipt(&valid, 1, 100));
    let (_, mut cancelled) = fixture();
    cancelled.cancel_pending();
    assert!(!cancelled.redeem_receipt(&valid, 1, 99));
}
