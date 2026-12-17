use super::*;
use core::cell::{Cell, RefCell};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const TWO: NonZeroU64 = NonZeroU64::new(2).unwrap();
const UPDATER: Incarnation = Incarnation {
    object: ONE,
    generation: TWO,
};
const REQUEST: Request = Request {
    provider_generation: TWO,
    purpose: Purpose::ReleaseMetadata,
    circuit: ONE,
};
const DEADLINE: u64 = 20;

#[derive(Default)]
struct Inert {
    time: Cell<u64>,
    reads: Cell<usize>,
    writes: Cell<usize>,
    fences: Cell<usize>,
    drains: Cell<usize>,
    ack: Cell<bool>,
    read_pending: Cell<bool>,
    expire_on_read: Cell<bool>,
    bad_write_count: Cell<bool>,
    write_step: Cell<Option<(Poll<usize>, u64)>>,
    handed_off: RefCell<Vec<u8>>,
}

impl IsolatedDuplex<u64> for &Inert {
    fn circuit(&self) -> NonZeroU64 {
        ONE
    }

    fn poll_read(
        &mut self,
        deadline: u64,
        output: &mut [u8],
    ) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, DEADLINE);
        self.reads.set(self.reads.get() + 1);
        output[0] = 42;
        if self.expire_on_read.get() {
            self.time.set(deadline);
        }
        if self.read_pending.get() {
            return Ok(Poll::Pending);
        }
        Ok(Poll::Ready(1))
    }

    fn poll_write(&mut self, deadline: u64, input: &[u8]) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, DEADLINE);
        self.writes.set(self.writes.get() + 1);
        if let Some((progress, now)) = self.write_step.take() {
            if let Poll::Ready(bytes) = progress {
                self.handed_off
                    .borrow_mut()
                    .extend_from_slice(&input[..bytes]);
            }
            self.time.set(now);
            return Ok(progress);
        }
        assert_eq!(input, &[13, 17]);
        Ok(Poll::Ready(if self.bad_write_count.get() { 3 } else { 2 }))
    }

    fn fence(&mut self) {
        self.fences.set(self.fences.get() + 1);
    }

    fn poll_drain(&mut self) -> Poll<()> {
        assert_eq!(self.fences.get(), 1);
        self.drains.set(self.drains.get() + 1);
        if self.ack.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[test]
fn the_issuer_checks_admission_owner_peer_purpose_circuit_and_generation_before_io() {
    let primary = Inert::default();
    let alternate = Inert::default();
    let mut key = OwnerKey::new(TWO);
    let mut other_key = OwnerKey::new(TWO);
    let (mut provider, admission) =
        Provider::bind(&mut key, UPDATER, DEADLINE, &primary, || primary.time.get());
    let (mut other, foreign) =
        Provider::bind(&mut other_key, UPDATER, DEADLINE, &alternate, || {
            alternate.time.get()
        });
    let stale = Incarnation {
        generation: ONE,
        ..UPDATER
    };

    for (proof, peer, request, failure) in [
        (None, UPDATER, REQUEST, Error::MissingAdmission),
        (Some(&foreign), UPDATER, REQUEST, Error::WrongOwner),
        (
            Some(&admission),
            UPDATER,
            Request {
                provider_generation: ONE,
                ..REQUEST
            },
            Error::StaleGeneration,
        ),
        (Some(&admission), stale, REQUEST, Error::WrongUpdater),
        (
            Some(&admission),
            Incarnation {
                object: TWO,
                ..UPDATER
            },
            REQUEST,
            Error::WrongUpdater,
        ),
        (
            Some(&admission),
            UPDATER,
            Request {
                purpose: Purpose::ArtifactPayload,
                ..REQUEST
            },
            Error::WrongPurpose,
        ),
        (
            Some(&admission),
            UPDATER,
            Request {
                circuit: TWO,
                ..REQUEST
            },
            Error::WrongCircuit,
        ),
    ] {
        assert_eq!(provider.issue(proof, peer, request).err(), Some(failure));
    }

    let lease = provider.issue(Some(&admission), UPDATER, REQUEST).unwrap();
    assert_eq!(lease.provider_generation(), TWO);
    assert_eq!(
        lease.selection(),
        Selection {
            updater: UPDATER,
            circuit: ONE,
            deadline: DEADLINE
        }
    );
    assert_eq!(
        provider.issue(Some(&admission), UPDATER, REQUEST).err(),
        Some(Error::Replay)
    );

    let mut output = [8, 9];
    assert_eq!(
        other.poll_read(&lease, UPDATER, &mut output),
        Err(Error::WrongOwner),
    );
    assert_eq!(
        provider.poll_read(&lease, stale, &mut output),
        Err(Error::WrongUpdater)
    );
    assert_eq!(
        provider.poll_write(&lease, UPDATER, &[0; MAX_IO_BYTES + 1]),
        Err(Error::InvalidLength),
    );
    assert_eq!(
        (output, primary.reads.get(), primary.writes.get()),
        ([8, 9], 0, 0)
    );
    assert_eq!((alternate.reads.get(), alternate.writes.get()), (0, 0));
    assert_eq!(provider.poll_drain(), Err(Error::NotRevoked));
}

#[test]
fn duplex_io_and_acknowledged_revocation_stay_with_the_issuing_owner() {
    let inert = Inert::default();
    let mut key = OwnerKey::new(TWO);
    let (mut provider, admission) =
        Provider::bind(&mut key, UPDATER, DEADLINE, &inert, || inert.time.get());
    let lease = provider.issue(Some(&admission), UPDATER, REQUEST).unwrap();
    let mut output = [8, 9];

    assert_eq!(
        provider.poll_write(&lease, UPDATER, &[13, 17]),
        Ok(Poll::Ready(2))
    );
    inert.read_pending.set(true);
    assert_eq!(
        provider.poll_read(&lease, UPDATER, &mut output),
        Ok(Poll::Pending)
    );
    assert_eq!(output, [8, 9]);
    inert.read_pending.set(false);
    assert_eq!(
        provider.poll_read(&lease, UPDATER, &mut output),
        Ok(Poll::Ready(1))
    );
    assert_eq!(output, [42, 9]);

    provider.revoke();
    provider.revoke();
    assert_eq!(
        provider.poll_read(&lease, UPDATER, &mut output),
        Err(Error::Revoked)
    );
    assert_eq!(
        provider.poll_write(&lease, UPDATER, &[13, 17]),
        Err(Error::Revoked)
    );
    assert_eq!(provider.poll_drain(), Ok(Poll::Pending));
    assert_eq!(
        provider.issue(Some(&admission), UPDATER, REQUEST).err(),
        Some(Error::Revoked)
    );
    inert.ack.set(true);
    assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
    assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
    assert_eq!(
        provider.issue(Some(&admission), UPDATER, REQUEST).err(),
        Some(Error::Revoked)
    );
    drop(provider);
    assert_eq!(
        (
            inert.reads.get(),
            inert.writes.get(),
            inert.fences.get(),
            inert.drains.get()
        ),
        (2, 1, 1, 2)
    );
}

#[test]
fn cancelling_before_issuance_waits_for_the_selected_transport_to_drain() {
    let inert = Inert::default();
    let mut key = OwnerKey::new(TWO);
    let (mut provider, admission) =
        Provider::bind(&mut key, UPDATER, DEADLINE, &inert, || inert.time.get());
    assert!(!provider.has_live_lease());
    assert_eq!(provider.poll_drain(), Err(Error::NotRevoked));

    provider.revoke();
    provider.revoke();
    assert_eq!(
        provider.issue(Some(&admission), UPDATER, REQUEST).err(),
        Some(Error::Revoked)
    );
    assert_eq!(provider.poll_drain(), Ok(Poll::Pending));
    assert!(!provider.is_drained());

    inert.ack.set(true);
    assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
    assert!(provider.is_drained());
    assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
    assert_eq!(
        provider.issue(Some(&admission), UPDATER, REQUEST).err(),
        Some(Error::Revoked)
    );
    assert!(!provider.has_live_lease());
    drop(provider);
    assert_eq!(
        (
            inert.reads.get(),
            inert.writes.get(),
            inert.fences.get(),
            inert.drains.get()
        ),
        (0, 0, 1, 2)
    );
}

#[test]
fn the_original_deadline_fences_idle_and_active_leases() {
    for phase in 0..3 {
        let inert = Inert::default();
        let mut key = OwnerKey::new(TWO);
        let (mut provider, admission) =
            Provider::bind(&mut key, UPDATER, DEADLINE, &inert, || inert.time.get());
        if phase == 0 {
            inert.time.set(DEADLINE);
            assert_eq!(
                provider.issue(Some(&admission), UPDATER, REQUEST).err(),
                Some(Error::Expired)
            );
        } else {
            let lease = provider.issue(Some(&admission), UPDATER, REQUEST).unwrap();
            let mut output = [8, 9];
            if phase == 1 {
                inert.time.set(DEADLINE);
                assert_eq!(provider.check_deadline(), Err(Error::Expired));
            } else {
                inert.expire_on_read.set(true);
            }
            assert_eq!(
                provider.poll_read(&lease, UPDATER, &mut output),
                Err(Error::Expired)
            );
            assert_eq!(output, [8, 9]);
        }
        assert_eq!(provider.poll_drain(), Ok(Poll::Pending));
        assert_eq!(inert.fences.get(), 1);
        assert_eq!(inert.reads.get(), usize::from(phase == 2));
        assert_eq!(inert.writes.get(), 0);
    }
}

#[test]
fn pending_and_partial_writes_keep_the_original_deadline_and_drain() {
    for late in [Poll::Pending, Poll::Ready(1)] {
        let inert = Inert::default();
        let mut key = OwnerKey::new(TWO);
        let (mut provider, admission) =
            Provider::bind(&mut key, UPDATER, DEADLINE, &inert, || inert.time.get());
        let lease = provider.issue(Some(&admission), UPDATER, REQUEST).unwrap();
        let input = [13, 17];

        inert.write_step.set(Some((Poll::Pending, DEADLINE - 2)));
        assert_eq!(
            provider.poll_write(&lease, UPDATER, &input),
            Ok(Poll::Pending)
        );
        assert!(inert.handed_off.borrow().is_empty());

        inert.write_step.set(Some((Poll::Ready(1), DEADLINE - 1)));
        assert_eq!(
            provider.poll_write(&lease, UPDATER, &input),
            Ok(Poll::Ready(1))
        );
        assert_eq!(inert.handed_off.borrow().as_slice(), &[13]);
        assert!(provider.has_live_lease());
        assert_eq!(inert.fences.get(), 0);

        inert.write_step.set(Some((late, DEADLINE)));
        assert_eq!(
            provider.poll_write(&lease, UPDATER, &input[1..]),
            Err(Error::Expired)
        );
        // An expired result cannot undo bytes already accepted by the transport.
        let accepted = if late.is_pending() {
            &input[..1]
        } else {
            &input[..]
        };
        assert_eq!(inert.handed_off.borrow().as_slice(), accepted);
        assert!(!provider.has_live_lease());
        assert_eq!(
            provider.poll_write(&lease, UPDATER, &input[1..]),
            Err(Error::Expired)
        );
        assert_eq!(
            provider.issue(Some(&admission), UPDATER, REQUEST).err(),
            Some(Error::Expired)
        );
        provider.revoke();
        assert_eq!((inert.writes.get(), inert.fences.get()), (3, 1));

        assert_eq!(provider.poll_drain(), Ok(Poll::Pending));
        assert!(!provider.is_drained());
        assert_eq!(provider.poll_drain(), Ok(Poll::Pending));
        assert!(!provider.is_drained());
        inert.ack.set(true);
        assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
        assert!(provider.is_drained());
        assert_eq!(provider.poll_drain(), Ok(Poll::Ready(())));
        assert_eq!(
            provider.issue(Some(&admission), UPDATER, REQUEST).err(),
            Some(Error::Expired)
        );
        assert_eq!(inert.handed_off.borrow().as_slice(), accepted);
        drop(provider);
        assert_eq!(
            (inert.writes.get(), inert.fences.get(), inert.drains.get()),
            (3, 1, 3)
        );
    }
}

#[test]
fn a_fault_fences_and_dropping_a_live_owner_never_claims_drain() {
    for fault in [false, true] {
        let inert = Inert::default();
        let mut key = OwnerKey::new(TWO);
        let (mut provider, admission) =
            Provider::bind(&mut key, UPDATER, DEADLINE, &inert, || inert.time.get());
        let lease = provider.issue(Some(&admission), UPDATER, REQUEST).unwrap();
        if fault {
            inert.bad_write_count.set(true);
            assert_eq!(
                provider.poll_write(&lease, UPDATER, &[13, 17]),
                Err(Error::Transport)
            );
            assert_eq!(
                provider.poll_write(&lease, UPDATER, &[13, 17]),
                Err(Error::Revoked)
            );
        }
        drop(provider);
        assert_eq!(inert.fences.get(), 1);
        assert_eq!(inert.drains.get(), 0);
    }
}
