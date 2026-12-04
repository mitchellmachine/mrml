// Wire binding for an already reserved stopped pair. A matching request cannot
// create a reservation, approve placement, or detach a member from its owner.
use super::{invalid, operation::{BINDING, SELECTION}, std};
use crate::stopped_fixture::{MEMBERS, StoppedFixtureSetting, SupervisorPairLease};
use mrml_package_format::ActivatedSystemRelease;
use std::io::{self, Read, Write};

// The capacity owner supplies a fresh identifier for its single outstanding
// transaction. It is public correlation data, never a bearer credential.
pub(crate) type Transaction = core::num::NonZeroU128;
const CHECKPOINT_OFFSET: usize = 8 + 16;
const GENERATIONS_OFFSET: usize = CHECKPOINT_OFFSET + 32;
const OFFER_BYTES: usize = GENERATIONS_OFFSET + 2 * 3 * 4;
const REQUEST_BYTES: usize = 8 + OFFER_BYTES + 40 + 2 * (8 + 64);

fn offer(lease: &SupervisorPairLease<'_>, transaction: Transaction, checkpoint: [u8; 32]) -> [u8; OFFER_BYTES] {
    let mut out = [0; OFFER_BYTES];
    out[..8].copy_from_slice(b"MRMLPOF2");
    out[8..24].copy_from_slice(&transaction.get().to_le_bytes());
    out[CHECKPOINT_OFFSET..GENERATIONS_OFFSET].copy_from_slice(&checkpoint);
    for (dest, (image, ram, cpu)) in out[GENERATIONS_OFFSET..].chunks_exact_mut(12).zip(lease.registrations()) {
        for (field, generation) in dest.chunks_exact_mut(4)
            .zip([image.generation(), ram.generation(), cpu.generation()]) {
            field.copy_from_slice(&generation.to_le_bytes());
        }
    }
    out
}

fn request(activation: ActivatedSystemRelease, offer: &[u8; OFFER_BYTES], checkpoint: [u8; 32]) -> io::Result<[u8; REQUEST_BYTES]> {
    let setting = StoppedFixtureSetting::value(activation).map_err(|_| invalid())?;
    if setting.as_bytes() != BINDING || &offer[..8] != b"MRMLPOF2"
        || offer[8..CHECKPOINT_OFFSET] == [0; 16]
        || offer[CHECKPOINT_OFFSET..GENERATIONS_OFFSET] != checkpoint
        || offer[GENERATIONS_OFFSET..].chunks_exact(4).any(|field| field == [0; 4]) {
        return Err(invalid());
    }
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(b"MRMLPRQ2");
    let (echo, selection) = out[8..].split_at_mut(OFFER_BYTES);
    echo.copy_from_slice(offer);
    selection[..40].copy_from_slice(setting.as_bytes());
    for (entry, (domain, digest)) in selection[40..].chunks_exact_mut(72).zip(MEMBERS) {
        entry[..8].copy_from_slice(&domain.0.to_le_bytes());
        entry[8..].copy_from_slice(&digest);
    }
    Ok(out)
}

// A scoped request keeps the authenticated Config startup, including its
// capability space, in the recovery process through receipt verification.
#[cfg(target_os = "linux")]
pub(crate) struct StartupRequest<'a, 'out>(&'a super::super::StoppedStartup<'out, 2, 6>);

#[cfg(target_os = "linux")]
impl<'a, 'out> StartupRequest<'a, 'out> {
    pub(crate) fn checked(
        startup: &'a mut super::super::StoppedStartup<'out, 2, 6>,
        supervisor: &crate::stopped_fixture::StoppedFixtureSupervisor<'_>,
    ) -> io::Result<Self> {
        startup.control.stopped_fixture_recovery(&startup.files, supervisor).map_err(|_| invalid())?;
        let active = startup.activation();
        let config = startup.control.configuration().recovered().configuration();
        let [budget, entry] = startup.reads;
        let pair = crate::InstalledPairBudgetSetting(crate::SettingId::new(5).unwrap())
            .read(config, &startup.space, budget, active).map_err(|_| invalid())?;
        if pair.map(|d| (d.domain, d.vcpus, d.total_pages)) != MEMBERS.map(|(id, _)| (id, 1, 6)) {
            return Err(invalid());
        }
        StoppedFixtureSetting(crate::SettingId::new(6).unwrap())
            .check(config, &startup.space, entry, active).map_err(|_| invalid())?;
        Ok(Self(startup))
    }

    pub(crate) fn exchange(self, mut owner: std::os::unix::net::UnixStream) -> io::Result<()> {
        let expected = reply(&mut owner, self.0.activation())?;
        owner.shutdown(std::net::Shutdown::Write)?;
        confirm(&mut owner, expected)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn check_malformed_offer(request: StartupRequest<'_, '_>) {
    let (mut parent, worker) = std::os::unix::net::UnixStream::pair().unwrap();
    parent.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    parent.write_all(&[0; OFFER_BYTES]).unwrap();
    parent.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(request.exchange(worker).is_err());
    let mut byte = [0];
    assert_eq!(parent.read(&mut byte).unwrap(), 0);
}

// Called by the designated worker only after the journal recovered the signed
// pair. The worker never interprets the offered generations as its own handles.
fn reply(stream: &mut (impl Read + Write), recovered: ActivatedSystemRelease) -> io::Result<[u8; 40]> {
    reply_for_checkpoint(stream, recovered, SELECTION)
}

fn reply_for_checkpoint(stream: &mut (impl Read + Write), recovered: ActivatedSystemRelease,
    checkpoint: [u8; 32]) -> io::Result<[u8; 40]> {
    let mut offered = [0; OFFER_BYTES];
    stream.read_exact(&mut offered)?;
    let frame = request(recovered, &offered, checkpoint)?;
    stream.write_all(&frame)?;
    Ok(receipt(&frame))
}

// This is a confirmation on the owner's existing process-bound channel.
// Its public digest binds the full request and grants no transferable rights.
#[cfg(target_os = "linux")]
pub(crate) fn exchange_file_startup(mut owner: std::os::unix::net::UnixStream,
    proposal: crate::hosted_recovery_probe::tests::FileStartupRequest<'_>) -> io::Result<()> {
    let (checkpoint, activation, _) = proposal.selection();
    let expected = reply_for_checkpoint(&mut owner, activation, checkpoint)?;
    owner.shutdown(std::net::Shutdown::Write)?;
    confirm(&mut owner, expected)
}

fn receipt(frame: &[u8; REQUEST_BYTES]) -> [u8; 40] {
    let mut result = [0; 40];
    result[..8].copy_from_slice(b"MRMLPLN2");
    result[8..].copy_from_slice(&mrml_crypto::Sha256::digest(frame));
    result
}

pub(super) fn confirm(stream: &mut impl Read, expected: [u8; 40]) -> io::Result<()> {
    let mut actual = [0; 40];
    stream.read_exact(&mut actual)?;
    let mut extra = [0; 1];
    if actual != expected || stream.read(&mut extra)? != 0 { return Err(invalid()); }
    Ok(())
}

pub(crate) struct PendingRequest<'a, 'lease> {
    lease: &'a SupervisorPairLease<'lease>,
    transaction: Transaction,
}

impl<'a, 'lease> PendingRequest<'a, 'lease> {
    pub(crate) fn new(lease: &'a SupervisorPairLease<'lease>, transaction: Transaction) -> Self {
        Self { lease, transaction }
    }

    // The real lease stays borrowed until the entire one-frame response ends.
    // An absent, malformed or interrupted exchange cannot be retried in place.
    // Success verifies the proposal only. Lending still needs the resource
    // owner's distinct approval on this exact authenticated worker session.
    pub(crate) fn exchange(pending: &mut Option<Self>, stream: &mut (impl Read + Write)) -> io::Result<[u8; 40]> {
        Self::exchange_for_checkpoint(pending, stream, SELECTION)
    }

    pub(crate) fn exchange_for_checkpoint(pending: &mut Option<Self>,
        stream: &mut (impl Read + Write), checkpoint: [u8; 32]) -> io::Result<[u8; 40]> {
        let current = pending.take().ok_or_else(invalid)?;
        let offered = offer(current.lease, current.transaction, checkpoint);
        let expected = request(current.lease.activation(), &offered, checkpoint)?;
        stream.write_all(&offered)?;
        let mut got = [0; REQUEST_BYTES];
        stream.read_exact(&mut got)?;
        let mut extra = [0];
        if got != expected || stream.read(&mut extra)? != 0 {
            return Err(invalid());
        }
        Ok(receipt(&got))
    }
}

// Exercise an issuer-approved reservation over ordinary connected host sockets.
// The full fixture additionally authenticates both worker processes.
#[cfg(target_os = "linux")]
pub(crate) fn check_approved_exchange<C: crate::stopped_fixture::StoppedCustody>(
    loan: &crate::hosted_recovery_probe::ApprovedBrokerLoan<C>,
) {
    let recovered = loan.lease().activation();
    std::thread::scope(|scope| {
        let (mut owner, mut worker) = std::os::unix::net::UnixStream::pair().unwrap();
        for stream in [&owner, &worker] {
            let limit = Some(std::time::Duration::from_secs(5));
            stream.set_read_timeout(limit).unwrap();
            stream.set_write_timeout(limit).unwrap();
        }
        let peer = scope.spawn(move || {
            let expected = reply(&mut worker, recovered).unwrap();
            worker.shutdown(std::net::Shutdown::Write).unwrap();
            confirm(&mut worker, expected).unwrap();
            expected
        });
        let mut pending = loan.take_request();
        let result = PendingRequest::exchange(&mut pending, &mut owner).unwrap();
        assert!(loan.take_request().is_none());
        owner.write_all(&result).unwrap();
        owner.shutdown(std::net::Shutdown::Write).unwrap();
        let expected = peer.join().unwrap();
        let mut wrong = result;
        wrong[8] ^= 1;
        assert!(confirm(&mut wrong.as_slice(), expected).is_err());
        assert!(confirm(&mut &result[..39], expected).is_err());
    });
}

// Exercise the wire against the same signed release and live host ledger loan
// used by the stopped fixture. The fixed transaction IDs below are test data.
pub(crate) fn check_signed_exchange(lease: &SupervisorPairLease<'_>, recovered: ActivatedSystemRelease) {
    struct Transcript<'a> {
        input: &'a [u8],
        output: std::vec::Vec<u8>,
    }
    impl Read for Transcript<'_> {
        fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> { self.input.read(dest) }
    }
    impl Write for Transcript<'_> {
        fn write(&mut self, src: &[u8]) -> io::Result<usize> { self.output.write(src) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let transaction = Transaction::new(91).unwrap();
    let offered = offer(lease, transaction, SELECTION);
    let mut wrong_checkpoint = offered;
    wrong_checkpoint[CHECKPOINT_OFFSET..GENERATIONS_OFFSET]
        .copy_from_slice(&super::operation::FILE_SELECTION);
    let mut refused = Transcript { input: &wrong_checkpoint, output: std::vec::Vec::new() };
    assert!(reply(&mut refused, recovered).is_err());
    assert!(refused.output.is_empty());

    let mut worker = Transcript { input: &offered, output: std::vec::Vec::new() };
    let expected = reply(&mut worker, recovered).unwrap();
    confirm(&mut expected.as_slice(), expected).unwrap();
    let mut extra_receipt = expected.to_vec();
    extra_receipt.push(0);
    assert!(confirm(&mut extra_receipt.as_slice(), expected).is_err());
    let good = worker.output;
    let check = |bytes: &[u8], tx, valid| {
        let mut pending = Some(PendingRequest::new(lease, tx));
        let mut owner = Transcript { input: bytes, output: std::vec::Vec::new() };
        assert_eq!(PendingRequest::exchange(&mut pending, &mut owner).is_ok(), valid);
        assert_eq!(owner.output, offer(lease, tx, SELECTION));
        let mut replay = Transcript { input: &good, output: std::vec::Vec::new() };
        assert!(PendingRequest::exchange(&mut pending, &mut replay).is_err());
        assert!(replay.output.is_empty());
    };
    check(&good, transaction, true);
    check(&good, Transaction::new(92).unwrap(), false);
    for index in [0, 8 + CHECKPOINT_OFFSET, 8 + GENERATIONS_OFFSET, 8 + GENERATIONS_OFFSET + 12, 8 + OFFER_BYTES + 8, REQUEST_BYTES - 1] {
        let mut wrong = good.clone();
        wrong[index] ^= 1;
        check(&wrong, transaction, false);
    }
    let mut swapped = good.clone();
    let (a, b) = swapped[8 + OFFER_BYTES + 40..].split_at_mut(72);
    a.swap_with_slice(b);
    check(&swapped, transaction, false);
    check(&good[..good.len() - 1], transaction, false);
    let mut extra = good.clone();
    extra.push(0);
    check(&extra, transaction, false);

    #[cfg(target_os = "linux")]
    std::thread::scope(|scope| {
        let (mut owner, mut worker) = std::os::unix::net::UnixStream::pair().unwrap();
        for stream in [&owner, &worker] {
            let timeout = Some(std::time::Duration::from_secs(5));
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
        }
        let child = scope.spawn(move || {
            reply(&mut worker, recovered).unwrap();
            worker.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let mut pending = Some(PendingRequest::new(lease, transaction));
        PendingRequest::exchange(&mut pending, &mut owner).unwrap();
        child.join().unwrap();
    });
}
