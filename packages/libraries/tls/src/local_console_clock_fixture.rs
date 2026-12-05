//! Disposable local-console UTC exchange. Built only in the TLS unit tests.
use crate::{Certificate, CertificateError};
use core::{cell::Cell, time::Duration};
use mrml_crypto::{ed25519_public, ed25519_sign, ed25519_verify};

#[derive(Clone, Copy, PartialEq, Eq)]
struct ClockBinding {
    source: [u8; 32],
    owner_epoch: NonZeroU64,
    revision: NonZeroU64,
    monotonic_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UtcInterval {
    earliest: u64,
    latest: u64,
}

impl UtcInterval {
    fn point(utc: u64) -> Self {
        Self { earliest: utc, latest: utc }
    }

    fn check(self, certificate: &Certificate<'_>) -> Result<(), CertificateError> {
        if self.earliest > self.latest {
            return Err(CertificateError::ClockUnavailable);
        }
        certificate.verify_time(self.earliest)?;
        certificate.verify_time(self.latest)
    }
}

const DOMAIN: &[u8] = b"MRML local-console updater UTC\0";
const VERSION: u8 = 1;
const CHALLENGE_LEN: usize = DOMAIN.len() + 1 + 3 * 8 + 32;
const SIGNED_LEN: usize = CHALLENGE_LEN + 16;
const RESPONSE_LEN: usize = SIGNED_LEN + 64;
const DEADLINE: Duration = Duration::from_secs(20);
const MAX_SIGNED_WIDTH: u64 = 4;
const MAX_PROJECTED_WIDTH: u64 = 16;

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unavailable,
    Binding,
    Random,
    Replay,
    Malformed,
    Signature,
    Clock,
    Discontinuity,
    Deadline,
    Interval,
    Rollback,
}

#[derive(Clone, Copy)]
struct Reading {
    tick: Duration,
    epoch: core::num::NonZeroU64,
    continuity: u64,
}

/// Fixture input contract. Each elapsed result must bound real elapsed time
/// between the two readings, including rate error, or report failure.
trait QualifiedTimer {
    fn read(&self) -> Result<Reading, Refusal>;
    fn elapsed(&self, start: Reading, end: Reading) -> Option<(Duration, Duration)>;
}

fn bounded_elapsed(
    timer: &impl QualifiedTimer,
    start: Reading,
    end: Reading,
) -> Result<(Duration, Duration), Refusal> {
    if start.epoch != end.epoch || start.continuity != end.continuity {
        return Err(Refusal::Discontinuity);
    }
    if end.tick < start.tick {
        return Err(Refusal::Clock);
    }
    timer
        .elapsed(start, end)
        .filter(|(lower, upper)| lower <= upper)
        .ok_or(Refusal::Clock)
}

// Supplied through the owner fixture, separately from console response bytes.
// This type has no constructor from the display clock or unsigned wall time.
#[derive(Clone, Copy)]
struct RetainedFloor(u64);

struct ConsoleOwner {
    binding: Cell<Option<ClockBinding>>,
    floor: Option<RetainedFloor>,
}

struct Exchange<'a, T> {
    owner: &'a ConsoleOwner,
    timer: &'a T,
    expected: ClockBinding,
    pending: Option<Pending>,
}

struct Pending {
    issued: Reading,
    challenge: [u8; CHALLENGE_LEN],
}

impl<'a, T: QualifiedTimer> Exchange<'a, T> {
    fn issue(
        owner: &'a ConsoleOwner,
        timer: &'a T,
        nonce: impl FnOnce(&mut [u8; 32]) -> Result<(), Refusal>,
    ) -> Result<(Self, [u8; CHALLENGE_LEN]), Refusal> {
        let expected = owner.binding.get().ok_or(Refusal::Unavailable)?;
        owner.floor.ok_or(Refusal::Unavailable)?;
        let issued = timer.read()?;
        if issued.epoch != expected.monotonic_epoch {
            return Err(Refusal::Binding);
        }
        let mut fresh = [0; 32];
        nonce(&mut fresh)?;
        if fresh == [0; 32] {
            return Err(Refusal::Random);
        }
        let mut challenge = [0; CHALLENGE_LEN];
        challenge[..DOMAIN.len()].copy_from_slice(DOMAIN);
        challenge[DOMAIN.len()] = VERSION;
        let mut fields = challenge[DOMAIN.len() + 1..].chunks_exact_mut(8);
        for field in [
            expected.owner_epoch,
            expected.revision,
            expected.monotonic_epoch,
        ] {
            fields
                .next()
                .unwrap()
                .copy_from_slice(&field.get().to_be_bytes());
        }
        challenge[CHALLENGE_LEN - 32..].copy_from_slice(&fresh);
        let pending = Some(Pending { issued, challenge });
        Ok((
            Self {
                owner,
                timer,
                expected,
                pending,
            },
            challenge,
        ))
    }

    /// The console supplies bytes only. Consume the challenge even when a
    /// response fails, so a second submission cannot reuse the operation.
    fn receive(&mut self, bytes: &[u8]) -> Result<VerifiedUtc<'a, T>, Refusal> {
        let pending = self.pending.take().ok_or(Refusal::Replay)?;
        let response = bytes.try_into().map_err(|_| Refusal::Malformed)?;
        self.verify_response(pending, response, self.timer.read()?)
    }

    /// Fixture transfer envelope: a four-byte big-endian body length followed
    /// by the unchanged signed response. Each read is limited to the remaining
    /// header or body. A failed frame also consumes the original challenge.
    fn receive_frame(
        &mut self,
        mut read: impl FnMut(&mut [u8]) -> usize,
    ) -> Result<VerifiedUtc<'a, T>, Refusal> {
        let pending = self.pending.take().ok_or(Refusal::Replay)?;
        let mut observed = pending.issued;
        observe_frame_time(self.timer, pending.issued, &mut observed)?;
        let mut header = [0; 4];
        read_frame_part(
            &mut header,
            &mut read,
            self.timer,
            pending.issued,
            &mut observed,
        )?;
        if u32::from_be_bytes(header) != RESPONSE_LEN as u32 {
            return Err(Refusal::Malformed);
        }
        let mut body = [0; RESPONSE_LEN];
        read_frame_part(
            &mut body,
            &mut read,
            self.timer,
            pending.issued,
            &mut observed,
        )?;
        self.verify_response(pending, &body, observed)
    }

    fn verify_response(
        &self,
        Pending { issued, challenge }: Pending,
        response: &[u8; RESPONSE_LEN],
        received: Reading,
    ) -> Result<VerifiedUtc<'a, T>, Refusal> {
        if self.owner.binding.get() != Some(self.expected) {
            return Err(Refusal::Binding);
        }
        if response[..DOMAIN.len()] != *DOMAIN || response[DOMAIN.len()] != VERSION {
            return Err(Refusal::Malformed);
        }
        if response[..CHALLENGE_LEN] != challenge {
            return Err(Refusal::Binding);
        }
        let (signed, signature) = response.split_at(SIGNED_LEN);
        if !ed25519_verify(&self.expected.source, signed, signature.try_into().unwrap()) {
            return Err(Refusal::Signature);
        }
        let earliest =
            u64::from_be_bytes(signed[CHALLENGE_LEN..CHALLENGE_LEN + 8].try_into().unwrap());
        let latest = u64::from_be_bytes(signed[CHALLENGE_LEN + 8..].try_into().unwrap());
        if latest
            .checked_sub(earliest)
            .is_none_or(|width| width > MAX_SIGNED_WIDTH)
        {
            return Err(Refusal::Interval);
        }
        if earliest < self.owner.floor.ok_or(Refusal::Unavailable)?.0 {
            return Err(Refusal::Rollback);
        }
        let verified = VerifiedUtc {
            owner: self.owner,
            timer: self.timer,
            expected: self.expected,
            issued,
            received,
            last: Some(received),
            signed: UtcInterval { earliest, latest },
        };
        verified.project(received)?;
        Ok(verified)
    }
}

fn observe_frame_time(
    timer: &impl QualifiedTimer,
    issued: Reading,
    observed: &mut Reading,
) -> Result<(), Refusal> {
    let now = timer.read()?;
    bounded_elapsed(timer, *observed, now)?;
    let (_, upper) = bounded_elapsed(timer, issued, now)?;
    if upper >= DEADLINE {
        return Err(Refusal::Deadline);
    }
    *observed = now;
    Ok(())
}

fn read_frame_part(
    mut remaining: &mut [u8],
    read: &mut impl FnMut(&mut [u8]) -> usize,
    timer: &impl QualifiedTimer,
    issued: Reading,
    observed: &mut Reading,
) -> Result<(), Refusal> {
    while !remaining.is_empty() {
        let count = read(remaining);
        if count == 0 || count > remaining.len() {
            return Err(Refusal::Malformed);
        }
        observe_frame_time(timer, issued, observed)?;
        remaining = &mut remaining[count..];
    }
    Ok(())
}

struct VerifiedUtc<'a, T> {
    owner: &'a ConsoleOwner,
    timer: &'a T,
    expected: ClockBinding,
    issued: Reading,
    received: Reading,
    last: Option<Reading>,
    signed: UtcInterval,
}

impl<T: QualifiedTimer> VerifiedUtc<'_, T> {
    fn project(&self, now: Reading) -> Result<UtcInterval, Refusal> {
        if self.owner.binding.get() != Some(self.expected) {
            return Err(Refusal::Binding);
        }
        // Sampling happened between issue and receive. At use the least
        // elapsed time is measured from receive, the greatest from issue.
        let (_, upper) = bounded_elapsed(self.timer, self.issued, now)?;
        let (lower, _) = bounded_elapsed(self.timer, self.received, now)?;
        if upper >= DEADLINE {
            return Err(Refusal::Deadline);
        }
        let ceil = upper
            .as_secs()
            .checked_add(u64::from(upper.subsec_nanos() != 0))
            .ok_or(Refusal::Interval)?;
        let earliest = self
            .signed
            .earliest
            .checked_add(lower.as_secs())
            .ok_or(Refusal::Interval)?;
        let latest = self
            .signed
            .latest
            .checked_add(ceil)
            .ok_or(Refusal::Interval)?;
        if latest
            .checked_sub(earliest)
            .is_none_or(|width| width > MAX_PROJECTED_WIDTH)
        {
            return Err(Refusal::Interval);
        }
        Ok(UtcInterval { earliest, latest })
    }

    fn utc(&mut self) -> Result<UtcInterval, Refusal> {
        let previous = self.last.take().ok_or(Refusal::Unavailable)?;
        let now = self.timer.read()?;
        bounded_elapsed(self.timer, previous, now)?;
        let utc = self.project(now)?;
        self.last = Some(now);
        Ok(utc)
    }
}

const SEED: [u8; 32] = [123; 32];

fn respond(
    challenge: &[u8; CHALLENGE_LEN],
    seed: &[u8; 32],
    sample_after_challenge: impl FnOnce() -> UtcInterval,
) -> [u8; RESPONSE_LEN] {
    // This fixture signer takes the exact challenge before calling its
    // independent reference. A signature cannot prove the signer's honesty
    // about when it actually sampled a reference.
    let utc = sample_after_challenge();
    let mut response = [0; RESPONSE_LEN];
    response[..CHALLENGE_LEN].copy_from_slice(challenge);
    response[CHALLENGE_LEN..CHALLENGE_LEN + 8].copy_from_slice(&utc.earliest.to_be_bytes());
    response[CHALLENGE_LEN + 8..SIGNED_LEN].copy_from_slice(&utc.latest.to_be_bytes());
    let signature = ed25519_sign(seed, &response[..SIGNED_LEN]);
    response[SIGNED_LEN..].copy_from_slice(&signature);
    response
}

use core::num::NonZeroU64;

struct FixtureTimer {
    sample: Cell<Option<Reading>>,
    rate_error: Duration,
}

impl FixtureTimer {
    fn exact() -> Self {
        Self {
            sample: Cell::new(Some(Reading {
                tick: Duration::ZERO,
                epoch: NonZeroU64::MIN,
                continuity: 0,
            })),
            rate_error: Duration::ZERO,
        }
    }

    fn at(&self, second: u64) {
        self.sample.set(Some(Reading {
            tick: Duration::from_secs(second),
            ..self.read().unwrap()
        }));
    }
}

impl QualifiedTimer for FixtureTimer {
    fn read(&self) -> Result<Reading, Refusal> {
        self.sample.get().ok_or(Refusal::Clock)
    }

    fn elapsed(&self, start: Reading, end: Reading) -> Option<(Duration, Duration)> {
        let elapsed = end.tick.checked_sub(start.tick)?;
        Some((
            elapsed.saturating_sub(self.rate_error),
            elapsed.checked_add(self.rate_error)?,
        ))
    }
}

fn owner() -> ConsoleOwner {
    ConsoleOwner {
        binding: Cell::new(Some(ClockBinding {
            source: ed25519_public(&SEED),
            owner_epoch: NonZeroU64::MIN,
            revision: NonZeroU64::MIN,
            monotonic_epoch: NonZeroU64::MIN,
        })),
        floor: Some(RetainedFloor(1000)),
    }
}

fn start<'a>(
    owner: &'a ConsoleOwner,
    timer: &'a FixtureTimer,
) -> (Exchange<'a, FixtureTimer>, [u8; CHALLENGE_LEN]) {
    Exchange::issue(owner, timer, |nonce| {
        *nonce = [43; 32];
        Ok(())
    })
    .ok()
    .unwrap()
}

const SIGNED_UTC: UtcInterval = UtcInterval {
    earliest: 1000,
    latest: 1002,
};

#[test]
fn local_console_utc_expands_transfer_delay_and_rejects_short_certificate() {
    let owner = owner();
    let timer = FixtureTimer::exact();
    let (mut operation, challenge) = start(&owner, &timer);
    let response = respond(&challenge, &SEED, || {
        timer.at(1);
        SIGNED_UTC
    });
    timer.at(8);
    let mut utc = operation.receive(&response).ok().unwrap();
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Replay));
    timer.at(10);
    let projected = utc.utc().unwrap();
    assert_eq!(
        projected,
        UtcInterval {
            earliest: 1002,
            latest: 1012
        }
    );
    let certificate = crate::x509::tests::fixture_certificate_valid_at(990, 1009);
    assert_eq!(SIGNED_UTC.check(&certificate), Ok(()));
    assert_eq!(
        projected.check(&certificate),
        Err(crate::CertificateError::Expired)
    );
    let certificate = crate::x509::tests::fixture_certificate_valid_at(1003, 1012);
    assert_eq!(projected.check(&certificate), Err(CertificateError::NotYetValid));
    let certificate = crate::x509::tests::fixture_certificate_valid_at(1002, 1012);
    assert_eq!(projected.check(&certificate), Ok(()));
    timer.at(20);
    assert_eq!(utc.utc(), Err(Refusal::Deadline));
}

#[test]
fn local_console_utc_rejects_wrong_wire_identity_and_replayed_nonce() {
    for (index, expected) in [
        (0, Refusal::Malformed),
        (DOMAIN.len(), Refusal::Malformed),
        (DOMAIN.len() + 8, Refusal::Binding),
        (DOMAIN.len() + 16, Refusal::Binding),
        (DOMAIN.len() + 24, Refusal::Binding),
        (CHALLENGE_LEN - 1, Refusal::Binding),
    ] {
        let owner = owner();
        let timer = FixtureTimer::exact();
        let (mut operation, mut wrong) = start(&owner, &timer);
        wrong[index] ^= 1;
        assert_eq!(
            operation
                .receive(&respond(&wrong, &SEED, || SIGNED_UTC))
                .err(),
            Some(expected)
        );
    }

    let owner = owner();
    let timer = FixtureTimer::exact();
    let (mut operation, challenge) = start(&owner, &timer);
    let response = respond(&challenge, &[124; 32], || SIGNED_UTC);
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Signature));

    let (mut operation, challenge) = start(&owner, &timer);
    let mut response = respond(&challenge, &SEED, || SIGNED_UTC);
    response[CHALLENGE_LEN + 7] ^= 1;
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Signature));

    let (mut operation, _) = start(&owner, &timer);
    assert_eq!(
        operation.receive(&response[..RESPONSE_LEN - 1]).err(),
        Some(Refusal::Malformed)
    );
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Replay));

    let (mut replacement, _) = Exchange::issue(&owner, &timer, |nonce| {
        *nonce = [44; 32];
        Ok(())
    })
    .ok()
    .unwrap();
    let old_response = respond(&challenge, &SEED, || SIGNED_UTC);
    assert_eq!(
        replacement.receive(&old_response).err(),
        Some(Refusal::Binding)
    );
}

#[test]
fn local_console_utc_keeps_owner_floor_and_deadline_separate() {
    let mut policy = owner();
    let timer = FixtureTimer::exact();
    policy.floor = None;
    assert_eq!(
        Exchange::issue(&policy, &timer, |_| Ok(())).err(),
        Some(Refusal::Unavailable)
    );
    policy.floor = Some(RetainedFloor(1001));
    let (mut operation, challenge) = start(&policy, &timer);
    let reply = respond(&challenge, &SEED, || SIGNED_UTC);
    assert_eq!(operation.receive(&reply).err(), Some(Refusal::Rollback));
    policy.floor = Some(RetainedFloor(1000));
    assert_eq!(
        Exchange::issue(&policy, &timer, |_| Err(Refusal::Random)).err(),
        Some(Refusal::Random)
    );
    assert_eq!(
        Exchange::issue(&policy, &timer, |_| Ok(())).err(),
        Some(Refusal::Random)
    );

    for (interval, delay, expected) in [
        (
            UtcInterval {
                earliest: 1001,
                latest: 1000,
            },
            1,
            Refusal::Interval,
        ),
        (
            UtcInterval {
                earliest: 1000,
                latest: 1005,
            },
            1,
            Refusal::Interval,
        ),
        (SIGNED_UTC, 15, Refusal::Interval),
        (SIGNED_UTC, 20, Refusal::Deadline),
        (UtcInterval::point(u64::MAX), 1, Refusal::Interval),
    ] {
        let timer = FixtureTimer::exact();
        let (mut operation, challenge) = start(&policy, &timer);
        let reply = respond(&challenge, &SEED, || interval);
        timer.at(delay);
        assert_eq!(operation.receive(&reply).err(), Some(expected));
    }

    let timer = FixtureTimer {
        rate_error: Duration::from_millis(500),
        ..FixtureTimer::exact()
    };
    let (mut operation, challenge) = start(&policy, &timer);
    let reply = respond(&challenge, &SEED, || SIGNED_UTC);
    timer.at(8);
    let mut utc = operation.receive(&reply).ok().unwrap();
    timer.at(10);
    assert_eq!(
        utc.utc(),
        Ok(UtcInterval {
            earliest: 1001,
            latest: 1013
        })
    );
}

#[test]
fn local_console_utc_revokes_on_clock_or_policy_discontinuity() {
    for (change, expected) in [
        (0, Refusal::Clock),
        (1, Refusal::Discontinuity),
        (2, Refusal::Discontinuity),
        (3, Refusal::Clock),
        (4, Refusal::Binding),
    ] {
        let owner = owner();
        let timer = FixtureTimer::exact();
        let (mut operation, challenge) = start(&owner, &timer);
        let reply = respond(&challenge, &SEED, || SIGNED_UTC);
        timer.at(8);
        let mut utc = operation.receive(&reply).ok().unwrap();
        timer.at(10);
        assert!(utc.utc().is_ok());
        let prior = timer.read().unwrap();
        match change {
            0 => timer.sample.set(None),
            1 => timer.sample.set(Some(Reading {
                continuity: 1,
                ..prior
            })),
            2 => timer.sample.set(Some(Reading {
                epoch: NonZeroU64::new(2).unwrap(),
                ..prior
            })),
            3 => timer.at(9), // backwards even compared with the last use
            _ => owner.binding.set(None),
        }
        assert_eq!(utc.utc(), Err(expected));
        timer.sample.set(Some(prior));
        assert_eq!(utc.utc(), Err(Refusal::Unavailable));
    }

    let owner = owner();
    let timer = FixtureTimer::exact();
    let (mut operation, challenge) = start(&owner, &timer);
    let response = respond(&challenge, &SEED, || SIGNED_UTC);
    let prior = timer.read().unwrap();
    timer.sample.set(None);
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Clock));
    assert_eq!(
        Exchange::issue(&owner, &timer, |_| Ok(())).err(),
        Some(Refusal::Clock)
    );
    timer.sample.set(Some(prior));
    let (mut operation, _) = start(&owner, &timer);
    let binding = owner.binding.get().unwrap();
    owner.binding.set(Some(ClockBinding {
        revision: NonZeroU64::new(2).unwrap(),
        ..binding
    }));
    assert_eq!(operation.receive(&response).err(), Some(Refusal::Binding));
}

fn transfer_frame(response: &[u8; RESPONSE_LEN]) -> [u8; 4 + RESPONSE_LEN] {
    let mut frame = [0; 4 + RESPONSE_LEN];
    frame[..4].copy_from_slice(&(RESPONSE_LEN as u32).to_be_bytes());
    frame[4..].copy_from_slice(response);
    frame
}

// Deliberately fragment header and body. The cursor also counts bytes read,
// so tests can check where input stopped without reporting its contents.
fn counted_read(input: &[u8], cursor: &mut usize, output: &mut [u8]) -> usize {
    let count = output.len().min(3).min(input.len() - *cursor);
    output[..count].copy_from_slice(&input[*cursor..*cursor + count]);
    *cursor += count;
    count
}

#[test]
fn local_console_frame_checks_length_before_body_access() {
    let owner = owner();
    let timer = FixtureTimer::exact();
    for length in [
        0,
        RESPONSE_LEN as u32 - 1,
        RESPONSE_LEN as u32 + 1,
        u32::MAX,
    ] {
        let (mut operation, _) = start(&owner, &timer);
        let mut frame = [0; 8];
        frame[..4].copy_from_slice(&length.to_be_bytes());
        let mut cursor = 0;
        let refusal = operation.receive_frame(|output| {
            assert!(cursor < 4, "body read after an invalid header");
            counted_read(&frame, &mut cursor, output)
        });
        assert_eq!(refusal.err(), Some(Refusal::Malformed));
        assert_eq!(cursor, 4);
        assert_eq!(
            operation.receive_frame(|_| panic!("second read")).err(),
            Some(Refusal::Replay)
        );
    }
}

#[test]
fn local_console_frame_accepts_a_fragmented_signed_response_once() {
    let owner = owner();
    let timer = FixtureTimer::exact();
    let (mut operation, challenge) = start(&owner, &timer);
    let frame = transfer_frame(&respond(&challenge, &SEED, || {
        timer.at(1);
        SIGNED_UTC
    }));
    let mut cursor = 0;
    let mut utc = operation
        .receive_frame(|output| {
            if cursor == 4 {
                timer.at(8);
            }
            counted_read(&frame, &mut cursor, output)
        })
        .ok()
        .unwrap();
    assert_eq!(cursor, frame.len());
    timer.at(10);
    assert_eq!(
        utc.utc(),
        Ok(UtcInterval {
            earliest: 1002,
            latest: 1012
        })
    );
    assert_eq!(
        operation.receive_frame(|_| panic!("second read")).err(),
        Some(Refusal::Replay)
    );
}

#[test]
fn local_console_frame_rejects_truncation_without_reopening() {
    let owner = owner();
    let timer = FixtureTimer::exact();
    for available in [0, 3, 4, 3 + RESPONSE_LEN] {
        let (mut operation, challenge) = start(&owner, &timer);
        let frame = transfer_frame(&respond(&challenge, &SEED, || SIGNED_UTC));
        let mut cursor = 0;
        let refusal = operation
            .receive_frame(|output| counted_read(&frame[..available], &mut cursor, output));
        assert_eq!(refusal.err(), Some(Refusal::Malformed));
        assert_eq!(cursor, available);
        assert_eq!(
            operation.receive_frame(|_| panic!("second read")).err(),
            Some(Refusal::Replay)
        );
    }
}

#[test]
fn local_console_frame_stops_after_deadline_or_clock_failure() {
    let owner = owner();
    for failure in [Refusal::Deadline, Refusal::Clock] {
        let timer = FixtureTimer::exact();
        let (mut operation, challenge) = start(&owner, &timer);
        let frame = transfer_frame(&respond(&challenge, &SEED, || SIGNED_UTC));
        timer.at(18);
        let mut cursor = 0;
        let refusal = operation.receive_frame(|output| {
            assert!(cursor <= 4, "read continued after time evidence failed");
            let count = counted_read(&frame, &mut cursor, output);
            if cursor > 4 {
                match failure {
                    Refusal::Deadline => timer.at(20),
                    Refusal::Clock => timer.sample.set(None),
                    _ => unreachable!(),
                }
            }
            count
        });
        assert_eq!(refusal.err(), Some(failure));
        assert_eq!(cursor, 7);
        assert_eq!(
            operation.receive_frame(|_| panic!("second read")).err(),
            Some(Refusal::Replay)
        );
    }
}
