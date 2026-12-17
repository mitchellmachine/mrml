use super::*;
use crate::guest_update::{OwnerKey, TransportError};
use core::cell::Cell;

const UPDATER: u64 = 3 << 32; // Includes valid task slot zero.
const ID: NonZeroU64 = NonZeroU64::MIN;

struct Delivery<'a> {
    sender: u64,
    request: &'a [u8],
    reply: [u8; FRAME_BYTES],
    reply_len: usize,
    fail_reply: bool,
}

impl<'a> Delivery<'a> {
    fn new(sender: u64, request: &'a [u8]) -> Self {
        Self {
            sender,
            request,
            reply: [0; FRAME_BYTES],
            reply_len: 0,
            fail_reply: false,
        }
    }

    fn assert_reply(&self, sequence: u64, status: Status, count: u16, payload: &[u8]) {
        assert_eq!(self.reply_len, HEADER_BYTES + payload.len());
        assert_eq!(
            self.reply[..HEADER_BYTES],
            header(status as u8, sequence, count)
        );
        assert_eq!(&self.reply[HEADER_BYTES..self.reply_len], payload);
    }
}

impl GuestIo for Delivery<'_> {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        frame[..self.request.len()].copy_from_slice(self.request);
        Some(Receipt {
            sender: self.sender,
            bytes: self.request.len(),
        })
    }

    fn reply(&mut self, frame: &[u8]) -> bool {
        if self.fail_reply {
            return false;
        }
        self.reply[..frame.len()].copy_from_slice(frame);
        self.reply_len = frame.len();
        true
    }
}

fn header(opcode: u8, sequence: u64, size: u16) -> [u8; HEADER_BYTES] {
    let mut frame = [0; HEADER_BYTES];
    frame[..2].copy_from_slice(&[VERSION, opcode]);
    frame[2..4].copy_from_slice(&size.to_le_bytes());
    frame[4..].copy_from_slice(&sequence.to_le_bytes());
    frame
}

#[derive(Default)]
struct Inert {
    circuit: Option<NonZeroU64>,
    calls: Cell<usize>,
    fences: Cell<usize>,
    drain_polls: Cell<usize>,
    ack: Cell<bool>,
}

impl IsolatedDuplex<u64> for &Inert {
    fn circuit(&self) -> NonZeroU64 {
        self.circuit.unwrap_or(ID)
    }
    fn poll_read(
        &mut self,
        deadline: u64,
        output: &mut [u8],
    ) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, 10);
        self.calls.set(self.calls.get() + 1);
        output[0] = 17;
        Ok(Poll::Ready(1))
    }
    fn poll_write(&mut self, deadline: u64, input: &[u8]) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, 10);
        assert_eq!(input, &[23]);
        self.calls.set(self.calls.get() + 1);
        Ok(Poll::Ready(1))
    }
    fn fence(&mut self) {
        self.fences.set(self.fences.get() + 1);
    }
    fn poll_drain(&mut self) -> Poll<()> {
        self.drain_polls.set(self.drain_polls.get() + 1);
        if self.ack.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[test]
fn launch_identity_is_checked_before_bytes_and_missing_selection_refuses() {
    assert!(Dispatcher::from_launch(1).is_none());
    let mut dispatcher = Dispatcher::from_launch(UPDATER).unwrap();
    let acquire = header(1, 1, 0);
    let mut forged = acquire.to_vec();
    forged.extend_from_slice(&UPDATER.to_le_bytes());

    let mut delivery = Delivery::new(UPDATER ^ (1 << 32), &forged);
    assert_eq!(
        dispatcher.serve_once(&mut delivery),
        Err(DispatchError::UnexpectedPeer)
    );
    assert_eq!(delivery.reply_len, 0);

    let mut delivery = Delivery::new(UPDATER, &forged);
    assert_eq!(
        dispatcher.serve_once(&mut delivery),
        Err(DispatchError::InvalidFrame)
    );
    assert_eq!(delivery.reply_len, 0);

    let mut delivery = Delivery::new(UPDATER, &acquire);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(1, Status::Unavailable, 0, &[]);
}

#[test]
fn only_the_delivered_updater_can_use_the_selected_lease_once_per_sequence() {
    let inert = Inert::default();
    let mut key = OwnerKey::new(ID);
    let launch = Dispatcher::from_launch(UPDATER).unwrap();
    let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || 0);
    let mut selected = Selected::new(provider, admission);
    let mut dispatcher = launch.with_selection(&mut selected);

    let before_acquire = header(2, 1, 1);
    let mut delivery = Delivery::new(UPDATER, &before_acquire);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(1, Status::Refused, 0, &[]);

    let acquire = header(1, 2, 0);
    let mut delivery = Delivery::new(UPDATER, &acquire);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(2, Status::Ready, 0, &[]);

    let mut write = header(3, 3, 1).to_vec();
    write.push(23);
    let mut delivery = Delivery::new(UPDATER + 1, &write);
    assert_eq!(
        dispatcher.serve_once(&mut delivery),
        Err(DispatchError::UnexpectedPeer)
    );
    assert_eq!((delivery.reply_len, inert.calls.get()), (0, 0));
    let mut delivery = Delivery::new(UPDATER, &write);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(3, Status::Ready, 1, &[]);

    let mut delivery = Delivery::new(UPDATER, &write);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(3, Status::Refused, 0, &[]);
    let read = header(2, 4, 1);
    let mut delivery = Delivery::new(UPDATER, &read);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(4, Status::Ready, 1, &[17]);
    assert_eq!(inert.calls.get(), 2);

    // Lease and sequence remain with the Network owner across dispatch calls.
    selected.revoke();
    assert_eq!(selected.poll_retirement(), Ok(Poll::Pending));
    inert.ack.set(true);
    assert_eq!(selected.poll_retirement(), Ok(Poll::Ready(())));
    let mut dispatcher = Dispatcher::from_launch(UPDATER)
        .unwrap()
        .with_selection(&mut selected);
    let read = header(2, 5, 1);
    let mut delivery = Delivery::new(UPDATER, &read);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(5, Status::Retired, 0, &[]);
    assert_eq!((inert.calls.get(), inert.fences.get()), (2, 1));
}

#[test]
fn uncertain_reply_fences_the_selection_and_prevents_replay() {
    let inert = Inert::default();
    let mut key = OwnerKey::new(ID);
    let launch = Dispatcher::from_launch(UPDATER).unwrap();
    let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || 0);
    let mut selected = Selected::new(provider, admission);
    let mut dispatcher = launch.with_selection(&mut selected);

    let acquire = header(1, 1, 0);
    let mut delivery = Delivery::new(UPDATER, &acquire);
    delivery.fail_reply = true;
    assert_eq!(
        dispatcher.serve_once(&mut delivery),
        Err(DispatchError::ReplyUncertain)
    );

    let request = header(2, 2, 1);
    let mut delivery = Delivery::new(UPDATER, &request);
    dispatcher.serve_once(&mut delivery).unwrap();
    delivery.assert_reply(2, Status::Retired, 0, &[]);
    assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
}

// This transport executes both ends of the normal wire protocol with an inert
// circuit and provenance supplied by the fixture. There are no devices or VMs.
mod bridge {
    use super::*;
    use mrml_network_lease::StreamOperation;
    use mrml_network_lease::guest::{self, InstalledLink, Peer};

    const NETWORK: u64 = (8 << 32) + 2;
    const BINDING: Binding = Binding {
        operation: StreamOperation {
            provider_generation: ID,
            stream: NonZeroU64::new(4).unwrap(),
            operation: NonZeroU64::new(6).unwrap(),
            scratch: NonZeroU64::new(7).unwrap(),
        },
        circuit: ID,
    };

    struct Trace {
        owner_now: Cell<u64>,
        client_now: Cell<u64>,
        queued_until: Cell<Option<u64>>,
        stale_reply: Cell<bool>,
        sent: Cell<usize>,
        published: Cell<usize>,
        expired: Cell<bool>,
        abandon: Cell<usize>,
    }

    impl Trace {
        fn new() -> Self {
            Self {
                owner_now: Cell::new(2),
                client_now: Cell::new(50_000),
                queued_until: Cell::new(None),
                stale_reply: Cell::new(false),
                sent: Cell::new(0),
                published: Cell::new(0),
                expired: Cell::new(false),
                abandon: Cell::new(0),
            }
        }
    }

    struct HostedLink<'a, 'b> {
        server: &'a mut Dispatcher<'b>,
        trace: &'a Trace,
        reply_peer: Peer,
    }

    impl InstalledLink for HostedLink<'_, '_> {
        fn exchange(
            &mut self,
            peer: Peer,
            request: &[u8],
            reply: &mut [u8],
        ) -> Option<guest::Delivery> {
            assert_eq!(peer.task_token(), NETWORK);
            self.trace.sent.set(self.trace.sent.get() + 1);
            self.trace.client_now.set(self.trace.client_now.get() + 1);
            if let Some(tick) = self.trace.queued_until.take() {
                self.trace.owner_now.set(tick);
            }
            let mut delivered = Delivery::new(UPDATER, request);
            if let Err(error) = self.server.serve_once(&mut delivered) {
                assert_eq!(delivered.reply_len, 0);
                self.trace.expired.set(error == DispatchError::Expired);
                return None;
            }
            let len = delivered.reply_len;
            reply[..len].copy_from_slice(&delivered.reply[..len]);
            if self.trace.stale_reply.get() {
                // Same delivered Network task and sequence, different selection.
                reply[HEADER_BYTES] ^= 2;
            }
            self.trace.published.set(self.trace.published.get() + 1);
            Some(guest::Delivery {
                sender: self.reply_peer,
                bytes: len,
            })
        }

        fn abandon(&mut self) {
            // The fixture records the control-plane notification. Only the
            // selected owner can turn transport drain into acknowledgment.
            self.trace.abandon.set(self.trace.abandon.get() + 1);
        }
    }

    #[test]
    fn retained_lease_round_trips_io_and_waits_for_real_drain() {
        let inert = Inert::default();
        let trace = Trace::new();
        let mut key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || {
            trace.owner_now.get()
        });
        let mut selected = Selected::new(provider, admission)
            .with_binding(BINDING)
            .unwrap();
        let mut dispatcher = launch.with_selection(&mut selected);
        let peer = Peer::from_task_token(NETWORK).unwrap();
        let link = HostedLink {
            server: &mut dispatcher,
            trace: &trace,
            reply_peer: peer,
        };
        let mut lease = guest::acquire(link, peer, BINDING, BINDING).unwrap();
        assert_eq!(lease.operation(), BINDING.operation);
        assert_eq!(*lease.binding(), BINDING);

        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_write(&[23])),
            Ok(Poll::Ready(1))
        );
        let mut output = [0];
        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_read(&mut output)),
            Ok(Poll::Ready(1))
        );
        assert_eq!(output, [17]);
        assert_eq!(
            lease.with_guest_stream(guest::GuestStream::poll_retire),
            Ok(Poll::Pending)
        );
        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_write(&[23])),
            Err(guest::Error::Retired)
        );
        assert_eq!(
            (trace.sent.get(), inert.calls.get(), inert.fences.get()),
            (4, 2, 1)
        );
        inert.ack.set(true);
        assert_eq!(
            lease.with_guest_stream(guest::GuestStream::poll_retire),
            Ok(Poll::Ready(()))
        );
        drop(lease);
        assert_eq!((trace.published.get(), trace.abandon.get()), (5, 0));
    }

    #[test]
    fn foreign_epoch_cannot_extend_a_queued_request_or_release_an_undrained_slot() {
        let inert = Inert::default();
        let trace = Trace::new();
        let mut key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || {
            trace.owner_now.get()
        });
        let mut selected = Selected::new(provider, admission)
            .with_binding(BINDING)
            .unwrap();
        let mut dispatcher = launch.with_selection(&mut selected);
        let peer = Peer::from_task_token(NETWORK).unwrap();
        let link = HostedLink {
            server: &mut dispatcher,
            trace: &trace,
            reply_peer: peer,
        };
        let mut lease = guest::acquire(link, peer, BINDING, ()).unwrap();
        assert_eq!((trace.client_now.get(), trace.owner_now.get()), (50_001, 2));

        trace.queued_until.set(Some(10));
        let mut output = [99];
        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_read(&mut output)),
            Err(guest::Error::Uncertain)
        );
        assert_eq!(
            (trace.client_now.get(), trace.owner_now.get()),
            (50_002, 10)
        );
        assert_eq!(output, [99]);
        assert!(trace.expired.get());
        assert_eq!(
            (trace.published.get(), inert.calls.get(), inert.fences.get()),
            (1, 0, 1)
        );
        drop(lease);
        assert_eq!(trace.abandon.get(), 1);

        assert_eq!(selected.poll_retirement(), Ok(Poll::Pending));
        let mut dispatcher = Dispatcher::from_launch(UPDATER)
            .unwrap()
            .with_selection(&mut selected);
        let mut retry = header(ACQUIRE_BOUND, 2, 0).to_vec();
        retry.extend_from_slice(&BINDING.encode());
        let mut delivered = Delivery::new(UPDATER, &retry);
        assert_eq!(
            dispatcher.serve_once(&mut delivered),
            Err(DispatchError::Expired)
        );
        assert_eq!((delivered.reply_len, inert.calls.get()), (0, 0));
        assert_eq!(selected.poll_retirement(), Ok(Poll::Pending));
        inert.ack.set(true);
        assert_eq!(selected.poll_retirement(), Ok(Poll::Ready(())));
    }

    #[test]
    fn refuses_a_stale_provider_selection_and_a_substituted_reply_peer() {
        let inert = Inert::default();
        let trace = Trace::new();
        let mut key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || {
            trace.owner_now.get()
        });
        let mut selected = Selected::new(provider, admission)
            .with_binding(BINDING)
            .unwrap();
        let mut dispatcher = launch.with_selection(&mut selected);
        let peer = Peer::from_task_token(NETWORK).unwrap();
        let stale = Binding {
            operation: StreamOperation {
                provider_generation: NonZeroU64::new(9).unwrap(),
                ..BINDING.operation
            },
            ..BINDING
        };
        let link = HostedLink {
            server: &mut dispatcher,
            trace: &trace,
            reply_peer: peer,
        };
        assert_eq!(
            guest::acquire(link, peer, stale, ()).err(),
            Some(guest::Error::Refused)
        );
        let substitute = Peer::from_task_token(NETWORK + (1 << 32)).unwrap();
        let link = HostedLink {
            server: &mut dispatcher,
            trace: &trace,
            reply_peer: substitute,
        };
        assert_eq!(
            guest::acquire(link, peer, BINDING, ()).err(),
            Some(guest::Error::UnexpectedPeer)
        );
        assert_eq!(
            (
                inert.calls.get(),
                trace.published.get(),
                trace.abandon.get()
            ),
            (0, 2, 2)
        );
    }

    #[test]
    fn authentic_peer_cannot_substitute_a_reply_from_a_different_operation() {
        let inert = Inert::default();
        let trace = Trace::new();
        let mut key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || {
            trace.owner_now.get()
        });
        let mut selected = Selected::new(provider, admission)
            .with_binding(BINDING)
            .unwrap();
        let mut dispatcher = launch.with_selection(&mut selected);
        let peer = Peer::from_task_token(NETWORK).unwrap();
        let link = HostedLink {
            server: &mut dispatcher,
            trace: &trace,
            reply_peer: peer,
        };
        let mut lease = guest::acquire(link, peer, BINDING, ()).unwrap();

        trace.stale_reply.set(true);
        let mut output = [52];
        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_read(&mut output)),
            Err(guest::Error::Uncertain),
        );
        assert_eq!(output, [52]);
        assert_eq!(
            lease.with_guest_stream(guest::GuestStream::poll_retire),
            Err(guest::Error::Uncertain)
        );
        assert_eq!((trace.sent.get(), inert.calls.get()), (2, 1));
        drop(lease);
        assert_eq!(trace.abandon.get(), 1);
    }

    fn frame_for(
        opcode: u8,
        sequence: u64,
        count: u16,
        binding: Binding,
    ) -> [u8; BOUND_HEADER_BYTES] {
        let mut frame = [0; BOUND_HEADER_BYTES];
        frame[..HEADER_BYTES].copy_from_slice(&header(opcode, sequence, count));
        frame[HEADER_BYTES..].copy_from_slice(&binding.encode());
        frame
    }

    #[test]
    fn owner_driver_expires_and_drains_an_idle_selection_before_reusing_the_slot() {
        use crate::guest_dispatch::driver::{DriverError, OwnerDriver, Progress};

        let clock = Cell::new(2);
        let clock_reads = Cell::new(0);
        let now = || {
            clock_reads.set(clock_reads.get() + 1);
            clock.get()
        };
        let old = Inert::default();
        let next = Inert::default();
        // Identical numeric generation does not make the exact owner interchangeable.
        let mut old_key = OwnerKey::new(ID);
        let mut next_key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut old_key, launch.updater, 10, &old, now);
        let mut offer = Some(
            Selected::new(provider, admission)
                .with_binding(BINDING)
                .unwrap(),
        );
        let mut driver = OwnerDriver::from_launch(UPDATER).unwrap();

        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Unavailable, 0, &BINDING.encode());
        let handle = driver.install(&mut offer).unwrap();
        assert!(offer.is_none());
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Ready, 0, &BINDING.encode());

        assert_eq!(driver.poll(&handle), Ok(Progress::Armed(10)));
        assert_eq!(old.drain_polls.get(), 0);
        // No request delivery is necessary to observe the original deadline.
        clock.set(10);
        let reads = clock_reads.get();
        assert!(!driver.retirement_started());
        assert_eq!(clock_reads.get(), reads);
        assert_eq!((old.fences.get(), old.drain_polls.get()), (0, 0));
        assert_eq!(driver.poll(&handle), Ok(Progress::Draining));
        let reads = clock_reads.get();
        assert!(driver.retirement_started());
        assert_eq!(clock_reads.get(), reads);
        assert_eq!((old.fences.get(), old.drain_polls.get()), (1, 1));

        let successor = Binding {
            operation: StreamOperation {
                operation: NonZeroU64::new(8).unwrap(),
                ..BINDING.operation
            },
            ..BINDING
        };
        let (provider, admission) = Provider::bind(&mut next_key, launch.updater, 20, &next, now);
        let mut next_offer = Some(
            Selected::new(provider, admission)
                .with_binding(successor)
                .unwrap(),
        );
        assert_eq!(
            driver.install(&mut next_offer).err(),
            Some(DriverError::Occupied)
        );
        assert!(next_offer.is_some());
        assert_eq!(driver.release(&handle), Err(DriverError::DrainPending));

        let read = frame_for(2, 2, 1, BINDING);
        let mut delivery = Delivery::new(UPDATER, &read);
        assert_eq!(
            driver.serve_once(&mut delivery),
            Err(DispatchError::Expired)
        );
        assert_eq!((delivery.reply_len, old.calls.get()), (0, 0));
        old.ack.set(true);
        assert_eq!(driver.poll(&handle), Ok(Progress::Drained));
        // Keep the drained owner installed until its reply can be served.
        assert_eq!(
            driver.install(&mut next_offer).err(),
            Some(DriverError::Occupied)
        );
        let retire = frame_for(RETIRE, 2, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &retire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(2, Status::Ready, 0, &BINDING.encode());
        driver.release(&handle).unwrap();

        let new_handle = driver.install(&mut next_offer).unwrap();
        assert_eq!(driver.poll(&handle), Err(DriverError::WrongOwner));
        assert_eq!(driver.abandon(&handle), Err(DriverError::WrongOwner));
        assert_eq!(driver.release(&handle), Err(DriverError::WrongOwner));
        assert_eq!(driver.poll(&new_handle), Ok(Progress::Armed(20)));
        assert_eq!(
            (next.calls.get(), next.fences.get(), next.drain_polls.get()),
            (0, 0, 0)
        );
    }

    #[test]
    fn owner_driver_completes_retirement_reply_before_replacement() {
        use crate::guest_dispatch::driver::{DriverError, OwnerDriver, Progress};

        let old = Inert::default();
        let next = Inert::default();
        let mut old_key = OwnerKey::new(ID);
        let generation = NonZeroU64::new(ID.get() + 1).unwrap();
        let mut next_key = OwnerKey::new(generation);
        let successor = Binding {
            operation: StreamOperation {
                provider_generation: generation,
                ..BINDING.operation
            },
            ..BINDING
        };
        let updater = Dispatcher::from_launch(UPDATER).unwrap().updater;
        let now = || 2;
        let (provider, admission) = Provider::bind(&mut old_key, updater, 10, &old, now);
        let mut offer = Some(
            Selected::new(provider, admission)
                .with_binding(BINDING)
                .unwrap(),
        );
        let (provider, admission) = Provider::bind(&mut next_key, updater, 20, &next, now);
        let mut replacement = Some(
            Selected::new(provider, admission)
                .with_binding(successor)
                .unwrap(),
        );
        let mut driver = OwnerDriver::from_launch(UPDATER).unwrap();

        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Unavailable, 0, &BINDING.encode());
        let handle = driver.install(&mut offer).unwrap();
        assert!(offer.is_none());
        assert!(!driver.has_live_lease(&handle));
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Ready, 0, &BINDING.encode());
        assert!(driver.has_live_lease(&handle));

        let retire = frame_for(RETIRE, 2, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &retire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(2, Status::Pending, 0, &BINDING.encode());
        assert!(!driver.has_live_lease(&handle));
        assert_eq!(driver.release(&handle), Err(DriverError::DrainPending));
        assert!(matches!(
            driver.install(&mut replacement),
            Err(DriverError::Occupied)
        ));
        old.ack.set(true);
        assert_eq!(driver.poll(&handle), Ok(Progress::Drained));
        assert_eq!(
            driver.release(&handle),
            Err(DriverError::RetirementReplyPending)
        );

        let retire = frame_for(RETIRE, 3, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &retire);
        delivery.fail_reply = true;
        assert_eq!(
            driver.serve_once(&mut delivery),
            Err(DispatchError::ReplyUncertain)
        );
        assert_eq!(
            driver.release(&handle),
            Err(DriverError::RetirementReplyPending)
        );
        assert!(matches!(
            driver.install(&mut replacement),
            Err(DriverError::Occupied)
        ));
        let retire = frame_for(RETIRE, 4, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &retire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(4, Status::Ready, 0, &BINDING.encode());
        driver.release(&handle).unwrap();

        let new_handle = driver.install(&mut replacement).unwrap();
        assert_eq!(driver.poll(&handle), Err(DriverError::WrongOwner));
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Refused, 0, &BINDING.encode());
        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, successor);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Ready, 0, &successor.encode());
        assert!(driver.has_live_lease(&new_handle));
    }

    #[test]
    fn owner_driver_abandon_keeps_custody_until_transport_acknowledges() {
        use crate::guest_dispatch::driver::{DriverError, OwnerDriver, Progress};

        let inert = Inert::default();
        let mut key = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) = Provider::bind(&mut key, launch.updater, 10, &inert, || 2);
        let mut driver = OwnerDriver::from_launch(UPDATER).unwrap();
        let mut unbound = Some(Selected::new(provider, admission));
        assert_eq!(
            driver.install(&mut unbound).err(),
            Some(DriverError::UnboundSelection)
        );

        let mut offer = Some(unbound.take().unwrap().with_binding(BINDING).unwrap());
        let handle = driver.install(&mut offer).unwrap();
        assert_eq!(driver.abandon(&handle), Ok(Progress::Draining));
        assert_eq!(driver.poll(&handle), Ok(Progress::Draining));
        assert_eq!(driver.release(&handle), Err(DriverError::DrainPending));
        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        driver.serve_once(&mut delivery).unwrap();
        delivery.assert_reply(1, Status::Retired, 0, &BINDING.encode());
        assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
        inert.ack.set(true);
        assert_eq!(driver.poll(&handle), Ok(Progress::Drained));
        driver.release(&handle).unwrap();
        assert_eq!(driver.poll(&handle), Err(DriverError::MissingSelection));
    }

    #[test]
    fn queued_retirement_reply_preserves_custody_across_activations() {
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::projection::{Control, Projection, ProjectionError, Step};

        struct ReplySlot<'a, 'b> {
            delivery: Delivery<'a>,
            queued: &'b mut Option<[u8; BOUND_HEADER_BYTES]>,
        }

        impl GuestIo for ReplySlot<'_, '_> {
            fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
                self.delivery.receive(frame)
            }

            fn reply(&mut self, frame: &[u8]) -> bool {
                if self.queued.is_some() {
                    return false;
                }
                *self.queued = Some(frame.try_into().unwrap());
                true
            }
        }

        let successor = Binding {
            operation: StreamOperation {
                provider_generation: NonZeroU64::new(ID.get() + 1).unwrap(),
                ..BINDING.operation
            },
            ..BINDING
        };
        let updater = Peer::from_task_token(UPDATER).unwrap();
        let launcher = Peer::from_task_token((11 << 32) + 5).unwrap();
        let identity = Dispatcher::from_launch(UPDATER).unwrap().updater;
        let mut queued = None;

        for binding in [BINDING, successor] {
            let inert = Inert::default();
            let mut key = OwnerKey::new(binding.operation.provider_generation);
            let (provider, admission) = Provider::bind(&mut key, identity, 10, &inert, || 2);
            let mut offer = Some(
                Selected::new(provider, admission)
                    .with_binding(binding)
                    .unwrap(),
            );
            let mut projection = Projection::from_launch(updater, launcher, &mut offer).unwrap();
            let install = Control::Install.encode(binding);
            let mut control = Delivery::new(launcher.task_token(), &install);
            assert_eq!(
                projection.serve_once(&mut control),
                Ok(Step::Owner(Progress::Armed(10)))
            );
            let acquire = frame_for(ACQUIRE_BOUND, 1, 0, binding);
            let mut delivery = Delivery::new(UPDATER, &acquire);
            assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
            delivery.assert_reply(1, Status::Ready, 0, &binding.encode());

            // Model the packet slot with a local value. Only the retirement
            // reply uses the bounded queue, which survives the projection.
            let mut retained_packet = Some(binding);
            let previous_reply = queued;
            if let Some(previous) = previous_reply {
                assert_eq!(previous, frame_for(Status::Ready as u8, 2, 0, BINDING));
                let stale_release = Control::Release.encode(BINDING);
                let mut control = Delivery::new(launcher.task_token(), &stale_release);
                assert_eq!(
                    projection.serve_with_packet_custody(&mut control, retained_packet.is_some()),
                    Err(ProjectionError::StaleNotification)
                );
                assert_eq!(projection.check_live_binding(binding), Ok(()));
                assert_eq!(queued, Some(previous));
            }

            inert.ack.set(true);
            let retire = frame_for(RETIRE, 2, 0, binding);
            let mut reply = ReplySlot {
                delivery: Delivery::new(UPDATER, &retire),
                queued: &mut queued,
            };
            let outcome =
                projection.serve_with_packet_custody(&mut reply, retained_packet.is_some());
            if let Some(previous) = previous_reply {
                assert_eq!(
                    outcome,
                    Err(ProjectionError::Dispatch(DispatchError::ReplyUncertain))
                );
                assert_eq!(queued, Some(previous));
                assert_eq!(projection.pending_retirement(), (false, true));
            } else {
                assert_eq!(outcome, Ok(Step::UpdaterReply));
                assert_eq!(queued, Some(frame_for(Status::Ready as u8, 2, 0, binding)));
            }

            let release = Control::Release.encode(binding);
            let mut control = Delivery::new(launcher.task_token(), &release);
            assert_eq!(
                projection.serve_with_packet_custody(&mut control, retained_packet.is_some()),
                Err(ProjectionError::PacketRetirementPending)
            );
            assert_eq!(retained_packet.take(), Some(binding));

            if let Some(previous) = previous_reply {
                assert_eq!(
                    projection.serve_once(&mut control),
                    Err(ProjectionError::Driver(DriverError::RetirementReplyPending))
                );
                assert_eq!(queued.take(), Some(previous));
                let retry = frame_for(RETIRE, 3, 0, binding);
                let mut reply = ReplySlot {
                    delivery: Delivery::new(UPDATER, &retry),
                    queued: &mut queued,
                };
                assert_eq!(projection.serve_once(&mut reply), Ok(Step::UpdaterReply));
                assert_eq!(queued, Some(frame_for(Status::Ready as u8, 3, 0, binding)));
            }
            assert_eq!(projection.pending_retirement(), (false, false));
            assert_eq!(projection.serve_once(&mut control), Ok(Step::Released));
            assert_eq!(projection.released_binding(), Some(binding));
            assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
        }
    }

    #[test]
    fn projection_decodes_inert_startup_io_and_retirement_on_delivered_routes() {
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::projection::{Control, Projection, ProjectionError, Step};

        // The fixture provides only local inert custody and a delivered sender
        // envelope. It never constructs a kernel capability or production grant.
        let inert = Inert::default();
        let tick = Cell::new(2);
        let mut owner = OwnerKey::new(ID);
        let launch = Dispatcher::from_launch(UPDATER).unwrap();
        let (provider, admission) =
            Provider::bind(&mut owner, launch.updater, 10, &inert, || tick.get());
        let mut offered = Some(
            Selected::new(provider, admission)
                .with_binding(BINDING)
                .unwrap(),
        );
        let updater = Peer::from_task_token(UPDATER).unwrap();
        let launcher = Peer::from_task_token((11 << 32) + 5).unwrap();
        assert!(Projection::from_launch(updater, updater, &mut offered).is_none());
        let mut projection = Projection::from_launch(updater, launcher, &mut offered).unwrap();
        assert!(offered.is_none());

        let start = Control::Install.encode(BINDING);
        let mut wrong_sender = Delivery::new(launcher.task_token() ^ (1 << 32), &start);
        assert_eq!(
            projection.serve_once(&mut wrong_sender),
            Err(ProjectionError::Dispatch(DispatchError::UnexpectedPeer)),
        );
        assert_eq!(wrong_sender.reply_len, 0);
        let stale = Binding {
            operation: StreamOperation {
                provider_generation: NonZeroU64::new(19).unwrap(),
                ..BINDING.operation
            },
            ..BINDING
        };
        let invalid = Control::Install.encode(stale);
        let mut delivery = Delivery::new(launcher.task_token(), &invalid);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::InvalidSelection)
        );
        let mut delivery = Delivery::new(launcher.task_token(), &start[..start.len() - 1]);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::InvalidControl)
        );

        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
        delivery.assert_reply(1, Status::Unavailable, 0, &BINDING.encode());

        let mut delivery = Delivery::new(launcher.task_token(), &start);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Ok(Step::Owner(Progress::Armed(10)))
        );
        assert_eq!(delivery.reply_len, 0);
        let mut delivery = Delivery::new(UPDATER, &acquire);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
        delivery.assert_reply(1, Status::Ready, 0, &BINDING.encode());

        let stale_abandon = Control::Abandon.encode(stale);
        let mut delivery = Delivery::new(launcher.task_token(), &stale_abandon);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::StaleNotification)
        );
        assert_eq!(inert.fences.get(), 0);

        let read = frame_for(2, 2, 1, BINDING);
        let mut delivery = Delivery::new(UPDATER, &read);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
        let mut bound_data = BINDING.encode().to_vec();
        bound_data.push(17);
        delivery.assert_reply(2, Status::Ready, 1, &bound_data);
        let mut write = frame_for(3, 3, 1, BINDING).to_vec();
        write.push(23);
        let mut delivery = Delivery::new(UPDATER, &write);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
        delivery.assert_reply(3, Status::Ready, 1, &BINDING.encode());

        assert_eq!(projection.check_live_binding(BINDING), Ok(()));
        tick.set(10);
        assert_eq!(
            projection.check_live_binding(BINDING),
            Err(super::super::projection::LeaseReadinessError::Unavailable)
        );
        assert_eq!(inert.fences.get(), 0);
        let timer = Control::Timer.encode(BINDING);
        let mut delivery = Delivery::new(launcher.task_token(), &timer);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Ok(Step::Owner(Progress::Draining))
        );
        let expired = frame_for(2, 4, 1, BINDING);
        let mut delivery = Delivery::new(UPDATER, &expired);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::Dispatch(DispatchError::Expired))
        );
        assert_eq!(
            (delivery.reply_len, inert.calls.get(), inert.fences.get()),
            (0, 2, 1)
        );

        let release = Control::Release.encode(BINDING);
        let mut delivery = Delivery::new(launcher.task_token(), &release);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::Driver(DriverError::DrainPending))
        );
        let abandon = Control::Abandon.encode(BINDING);
        let mut delivery = Delivery::new(launcher.task_token(), &abandon);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Ok(Step::Owner(Progress::Draining))
        );
        inert.ack.set(true);
        let drain = Control::Drain.encode(BINDING);
        let mut delivery = Delivery::new(launcher.task_token(), &drain);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Ok(Step::Owner(Progress::Drained))
        );
        let retire = frame_for(RETIRE, 4, 0, BINDING);
        let mut delivery = Delivery::new(UPDATER, &retire);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::UpdaterReply));
        delivery.assert_reply(4, Status::Ready, 0, &BINDING.encode());
        let mut delivery = Delivery::new(launcher.task_token(), &release);
        assert_eq!(projection.serve_once(&mut delivery), Ok(Step::Released));
        let mut delivery = Delivery::new(launcher.task_token(), &drain);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::StaleNotification)
        );
        let mut delivery = Delivery::new(launcher.task_token(), &start);
        assert_eq!(
            projection.serve_once(&mut delivery),
            Err(ProjectionError::InvalidSelection)
        );
    }

    #[test]
    fn startup_withdraws_before_readiness_and_accepts_fresh_reoffer() {
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::projection::{Control, ProjectionError, Step};
        use crate::guest_dispatch::startup::{
            BootstrapIo, ControlReceipt, InstalledRoutes, LaunchHandoff, ReleaseCompletion,
            Startup, StartupError,
        };

        use mrml_kernel::arch::x86_64::UserContext;
        use mrml_kernel::{
            Endpoint, FixedPeerBinding, FixedPeerDelivery, FixedPeerDirection, FixedPeerError,
            LauncherReceiptRoute, ObjectId, PhysAddr, Priority, ReceivedMessage, Rights,
            TaskId, TaskRuntime,
        };

        struct CompletionRoute {
            runtime: TaskRuntime<2, 3>,
            binding: FixedPeerBinding,
            previous: Option<ReceivedMessage>,
            launcher: TaskId,
            network: TaskId,
            scope: InstalledRoutes,
        }

        impl CompletionRoute {
            fn install(scope: InstalledRoutes) -> (Self, InstalledRoutes) {
                let mut runtime = TaskRuntime::new(1000, 1).unwrap();
                let mut create = |root| {
                    runtime
                        .create(
                            Priority::NORMAL,
                            UserContext::new(PhysAddr::new(root).unwrap(), 0x40_0000, 0x70_0000)
                                .unwrap(),
                        )
                        .unwrap()
                };
                let launcher = create(0x20_0000);
                let network = create(0x30_0000);
                let mut direction = |sender, object| {
                    let object = ObjectId(object);
                    let control = runtime
                        .capabilities_mut(launcher)
                        .unwrap()
                        .insert(object, Rights::CONTROL)
                        .unwrap();
                    let signal = runtime
                        .capabilities_mut(sender)
                        .unwrap()
                        .insert(object, Rights::SIGNAL)
                        .unwrap();
                    FixedPeerDirection::new(sender, Endpoint::new(object), signal, control)
                };
                let control = direction(launcher, scope.control_object.get());
                let completion = direction(network, scope.reply_object.get());
                let binding = runtime
                    .install_fixed_peer(launcher, control, completion)
                    .unwrap();
                runtime.start();
                let scope = InstalledRoutes {
                    launcher: Peer::from_task_token(launcher.token()).unwrap(),
                    guest: Peer::from_task_token(network.token()).unwrap(),
                    ..scope
                };
                (
                    Self {
                        runtime,
                        binding,
                        previous: None,
                        launcher,
                        network,
                        scope,
                    },
                    scope,
                )
            }

            fn payload(completion: ReleaseCompletion) -> [u8; Binding::BYTES + 40] {
                let mut payload = [0; Binding::BYTES + 40];
                payload[..Binding::BYTES].copy_from_slice(&completion.binding.encode());
                for (field, bytes) in [
                    completion.network.task_token(),
                    completion.launcher.task_token(),
                    completion.updater.task_token(),
                    completion.control_object.get(),
                    completion.reply_object.get(),
                ]
                .into_iter()
                .zip(payload[Binding::BYTES..].chunks_exact_mut(8))
                {
                    bytes.copy_from_slice(&field.to_le_bytes());
                }
                payload
            }

            fn queue(
                &mut self,
                completion: ReleaseCompletion,
            ) -> Result<FixedPeerDelivery, FixedPeerError> {
                self.runtime.deliver_fixed_peer(
                    &mut self.binding,
                    self.network,
                    &Self::payload(completion),
                    0,
                )
            }

            fn consume(&mut self) -> ReceivedMessage {
                self.runtime
                    .receive_ipc_envelope_bounded(self.launcher, Binding::BYTES + 40, 0)
                    .unwrap()
            }

            fn confirm(
                &mut self,
                expected: ReleaseCompletion,
                delivery: FixedPeerDelivery,
                envelope: &ReceivedMessage,
            ) -> Result<ReleaseCompletion, FixedPeerError> {
                let payload = Self::payload(expected);
                let mut registrar = LauncherReceiptRoute::from_startup(
                    &self.runtime,
                    &mut self.binding,
                    self.launcher,
                    self.network,
                    ObjectId(self.scope.control_object.get()),
                    ObjectId(self.scope.reply_object.get()),
                    &payload,
                )?;
                let receipt = registrar.confirm(&self.runtime, delivery, envelope)?;
                assert_eq!(receipt.delivery(), delivery);
                Ok(expected)
            }

            fn receive(
                &mut self,
                completion: ReleaseCompletion,
                expected: ReleaseCompletion,
            ) -> Option<ReleaseCompletion> {
                if completion != expected
                    || completion.control_object != self.scope.control_object
                    || completion.reply_object != self.scope.reply_object
                    || completion.updater != self.scope.updater
                    || completion.launcher.task_token() != self.launcher.token()
                    || completion.network.task_token() != self.network.token()
                {
                    return None;
                }
                let payload = Self::payload(expected);
                let control = ObjectId(self.scope.control_object.get());
                let reply = ObjectId(self.scope.reply_object.get());
                assert!(LauncherReceiptRoute::from_startup(
                    &self.runtime,
                    &mut self.binding,
                    self.launcher,
                    self.network,
                    reply,
                    control,
                    &payload,
                )
                .is_err());
                let delivery = self.queue(completion).ok()?;
                let envelope = self.consume();
                let result = self.confirm(expected, delivery, &envelope).ok()?;
                self.previous = Some(envelope);
                Some(result)
            }
        }

        // Hosted Launcher endpoint. The fixture supplies authenticated
        // delivery separately from the completion published by Network.
        struct LauncherRelease<R> {
            expected: ReleaseCompletion,
            held: Option<(InstalledRoutes, R)>,
        }

        impl<R> LauncherRelease<R> {
            fn confirm(
                &mut self,
                routes: &InstalledRoutes,
                published: ReleaseCompletion,
                received: Option<ReleaseCompletion>,
            ) -> Option<ReleaseCompletion> {
                let (held_routes, _) = self.held.as_ref()?;
                if held_routes != routes
                    || published != self.expected
                    || received != Some(self.expected)
                {
                    return None;
                }
                self.held.take();
                Some(published)
            }
        }

        struct Script<'a, 'b>(
            &'a core::cell::RefCell<Delivery<'b>>,
            &'a Cell<Option<ReleaseCompletion>>,
            &'a Cell<Option<ReleaseCompletion>>,
            &'a core::cell::RefCell<LauncherRelease<&'a mut [u8; 16]>>,
        );
        impl BootstrapIo for Script<'_, '_> {
            fn authorizes(&self, _: &InstalledRoutes) -> bool {
                true // Inert route fixture.
            }
            fn receive_control(
                &mut self,
                routes: &InstalledRoutes,
                frame: &mut [u8],
            ) -> Option<ControlReceipt> {
                Some(ControlReceipt {
                    endpoint: routes.control_object,
                    receipt: self.0.borrow_mut().receive(frame)?,
                })
            }
            fn reply(&mut self, _: &InstalledRoutes, frame: &[u8]) -> bool {
                self.0.borrow_mut().reply(frame)
            }
            fn poll_release_confirmation(
                &mut self,
                routes: &InstalledRoutes,
                completion: ReleaseCompletion,
            ) -> Option<ReleaseCompletion> {
                self.1.set(Some(completion));
                self.3
                    .borrow_mut()
                    .confirm(routes, completion, self.2.take())
            }
        }

        let z = |value| NonZeroU64::new(value).unwrap();
        let scope = InstalledRoutes {
            guest: Peer::from_task_token((7 << 32) + 2).unwrap(),
            launcher: Peer::from_task_token((11 << 32) + 5).unwrap(),
            updater: Peer::from_task_token(UPDATER).unwrap(),
            control_object: z(17),
            reply_object: z(18),
            reply_token: z(5 << 32),
        };
        let successor = Binding {
            operation: StreamOperation {
                provider_generation: z(ID.get() + 1),
                ..BINDING.operation
            },
            ..BINDING
        };
        for installed_before_cancel in [false, true] {
            let (mut completion_route, scope) = CompletionRoute::install(scope);
            let old = Inert::default();
            let next = Inert::default();
            let mut old_key = OwnerKey::new(ID);
            let mut stale_key = OwnerKey::new(ID);
            let mut next_key = OwnerKey::new(successor.operation.provider_generation);
            let updater = Dispatcher::from_launch(UPDATER).unwrap().updater;
            let now = || 2;
            let select = |(provider, admission), binding| {
                Selected::new(provider, admission)
                    .with_binding(binding)
                    .unwrap()
            };
            let old_offer = select(
                Provider::bind(&mut old_key, updater, 10, &old, now),
                BINDING,
            );
            let stale_offer = select(
                Provider::bind(&mut stale_key, updater, 10, &next, now),
                BINDING,
            );
            let next_offer = select(
                Provider::bind(&mut next_key, updater, 10, &next, now),
                successor,
            );
            let fresh_inert = Inert::default();
            let fresh_binding = Binding {
                operation: StreamOperation {
                    provider_generation: z(successor.operation.provider_generation.get() + 1),
                    ..successor.operation
                },
                ..successor
            };
            let mut fresh_key = OwnerKey::new(fresh_binding.operation.provider_generation);
            let fresh_offer = select(
                Provider::bind(&mut fresh_key, updater, 10, &fresh_inert, now),
                fresh_binding,
            );
            let install = Control::Install.encode(BINDING);
            let abandon = Control::Abandon.encode(BINDING);
            let release = Control::Release.encode(BINDING);
            let drain = Control::Drain.encode(BINDING);
            let next_install = Control::Install.encode(successor);
            let next_abandon = Control::Abandon.encode(successor);
            let next_release = Control::Release.encode(successor);
            let canceled_acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
            let acquire = frame_for(ACQUIRE_BOUND, 1, 0, successor);
            let old_event =
                core::cell::RefCell::new(Delivery::new(scope.launcher.task_token(), &install));
            let new_event =
                core::cell::RefCell::new(Delivery::new(scope.launcher.task_token(), &next_install));
            let expected = ReleaseCompletion {
                binding: BINDING,
                network: scope.guest,
                launcher: scope.launcher,
                updater: scope.updater,
                control_object: scope.control_object,
                reply_object: scope.reply_object,
            };
            let mut reservation = [0xa5; 16];
            let mut next_reservation = [0x5a; 16];
            let launcher_release = core::cell::RefCell::new(LauncherRelease {
                expected,
                held: Some((scope, &mut reservation)),
            });
            let published = Cell::new(None);
            let receipt = Cell::new(None);
            let mut offer = Some(LaunchHandoff::from_installed(
                scope,
                Some(old_offer),
                Script(&old_event, &published, &receipt, &launcher_release),
            ));
            let mut stale = Some(LaunchHandoff::from_installed(
                scope,
                Some(stale_offer),
                Script(&old_event, &published, &receipt, &launcher_release),
            ));
            let mut replacement = Some(LaunchHandoff::from_installed(
                scope,
                Some(next_offer),
                Script(&new_event, &published, &receipt, &launcher_release),
            ));
            let mut fresh = Some(LaunchHandoff::from_installed(
                scope,
                Some(fresh_offer),
                Script(&new_event, &published, &receipt, &launcher_release),
            ));
            let mut service = Startup::take_handoff(scope.guest, &mut offer).unwrap();
            assert_eq!(
                service.replace_handoff(&mut replacement),
                Err(StartupError::HandoffOccupied)
            );
            if installed_before_cancel {
                assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Armed(10))));
            }
            // Drive the same authenticated projection through the caller's route.
            *old_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &abandon);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Draining)));
            *old_event.borrow_mut() = Delivery::new(UPDATER, &canceled_acquire);
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            old_event
                .borrow()
                .assert_reply(1, Status::Retired, 0, &BINDING.encode());
            *old_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &release);
            assert_eq!(
                service.serve_once(),
                Err(ProjectionError::Driver(DriverError::DrainPending))
            );
            assert_eq!(
                service.replace_handoff(&mut replacement),
                Err(StartupError::HandoffOccupied)
            );
            old.ack.set(true);
            *old_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &drain);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Drained)));
            assert_eq!(
                service.replace_handoff(&mut replacement),
                Err(StartupError::HandoffOccupied)
            );
            *old_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &release);
            assert_eq!(service.serve_once(), Ok(Step::Released));
            assert_eq!(
                service.replace_handoff(&mut replacement),
                Err(StartupError::HandoffOccupied)
            );
            assert!(!service.poll_release_completion());
            assert_eq!(published.get(), Some(expected));
            assert!(launcher_release.borrow().held.is_some());
            for unrelated in [
                ReleaseCompletion {
                    binding: successor,
                    ..expected
                },
                ReleaseCompletion {
                    launcher: scope.updater,
                    ..expected
                },
                ReleaseCompletion {
                    reply_object: scope.control_object,
                    ..expected
                },
            ] {
                receipt.set(Some(unrelated));
                assert!(!service.poll_release_completion());
                assert!(launcher_release.borrow().held.is_some());
                assert_eq!(
                    service.replace_handoff(&mut replacement),
                    Err(StartupError::HandoffOccupied)
                );
            }

            let wrong_route = ReleaseCompletion {
                reply_object: scope.control_object,
                ..expected
            };
            assert_eq!(completion_route.receive(wrong_route, expected), None);
            assert!(launcher_release.borrow().held.is_some());
            receipt.set(completion_route.receive(published.get().unwrap(), expected));
            assert!(service.poll_release_completion());
            assert!(launcher_release.borrow().held.is_none());
            assert_eq!(
                service.replace_handoff(&mut stale),
                Err(StartupError::StaleReplacement)
            );
            assert!(stale.is_some());
            service.replace_handoff(&mut replacement).unwrap();
            assert!(replacement.is_none());
            *new_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &abandon);
            assert_eq!(
                service.serve_once(),
                Err(ProjectionError::StaleNotification)
            );
            *new_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &next_install);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Armed(10))));
            *new_event.borrow_mut() = Delivery::new(UPDATER, &acquire);
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            new_event
                .borrow()
                .assert_reply(1, Status::Ready, 0, &successor.encode());
            *new_event.borrow_mut() = Delivery::new(UPDATER, &acquire);
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            new_event
                .borrow()
                .assert_reply(1, Status::Refused, 0, &successor.encode());
            next.ack.set(true);
            *new_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &next_abandon);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Drained)));
            *new_event.borrow_mut() = Delivery::new(scope.launcher.task_token(), &next_release);
            assert_eq!(service.serve_once(), Ok(Step::Released));
            let next_completion = ReleaseCompletion {
                binding: successor,
                ..expected
            };
            *launcher_release.borrow_mut() = LauncherRelease {
                expected: next_completion,
                held: Some((scope, &mut next_reservation)),
            };
            assert!(!service.poll_release_completion());
            assert_eq!(published.get(), Some(next_completion));

            let wrong_reply = ObjectId(scope.reply_object.get() + 1);
            let wrong_signal = completion_route
                .runtime
                .capabilities_mut(completion_route.network)
                .unwrap()
                .insert(wrong_reply, Rights::SIGNAL)
                .unwrap();
            completion_route
                .runtime
                .deliver_ipc(
                    completion_route.network,
                    completion_route.launcher,
                    &mut Endpoint::new(wrong_reply),
                    wrong_signal,
                    &CompletionRoute::payload(next_completion),
                    &[],
                )
                .unwrap();
            let wrong_envelope = completion_route.consume();
            assert_eq!(wrong_envelope.sender(), completion_route.network);
            assert_eq!(wrong_envelope.endpoint(), wrong_reply);
            let previous_envelope = completion_route.previous.take().unwrap();
            assert_eq!(previous_envelope.endpoint().0, scope.reply_object.get());
            assert_eq!(
                previous_envelope.message().payload(),
                CompletionRoute::payload(expected)
            );

            let current = completion_route.queue(next_completion).unwrap();
            for unrelated in [&previous_envelope, &wrong_envelope] {
                let refusal = completion_route.confirm(next_completion, current, unrelated);
                assert_eq!(refusal, Err(FixedPeerError::StaleDelivery));
                receipt.set(refusal.ok());
                assert!(!service.poll_release_completion());
                assert!(launcher_release.borrow().held.is_some());
                assert_eq!(
                    completion_route.queue(next_completion),
                    Err(FixedPeerError::Pending)
                );
                assert_eq!(
                    service.replace_handoff(&mut fresh),
                    Err(StartupError::HandoffOccupied)
                );
                assert!(fresh.is_some());
            }

            let matching = completion_route.consume();
            receipt.set(completion_route.confirm(next_completion, current, &matching).ok());
            assert!(service.poll_release_completion());
            assert!(launcher_release.borrow().held.is_none());
            assert_eq!(
                completion_route.confirm(next_completion, current, &matching),
                Err(FixedPeerError::StaleDelivery)
            );
            assert!(service.poll_release_completion());
            service.replace_handoff(&mut fresh).unwrap();
            assert!(fresh.is_none());
            assert_eq!(
                (old.calls.get(), old.fences.get(), next.fences.get()),
                (0, 1, 1)
            );
        }
    }

    #[test]
    fn startup_moves_the_exact_route_once_and_keeps_custody_until_drain() {
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::projection::{
            Control, LeaseReadinessError, ProjectionError, Step,
        };
        use crate::guest_dispatch::startup::{
            BootstrapIo, ControlReceipt, InstalledRoutes, LaunchHandoff, PacketStartupError,
            Startup, StartupError,
            serve_uninstalled,
        };

        use crate::guest_dispatch::packet::{
            Delivery as PacketDelivery, InstalledPacketIo, PacketReply, WIRE_VERSION,
        };

        struct PacketAdapter<'a> {
            endpoints: (Peer, Peer),
            routes: InstalledRoutes,
            binding: Binding,
            checks: &'a Cell<(u8, u8)>,
            next: u64,
            pending: Option<PacketDelivery>,
        }

        impl InstalledPacketIo for PacketAdapter<'_> {
            fn authorizes(&self, network: Peer, peer: Peer) -> bool {
                let (registration, endpoints) = self.checks.get();
                self.checks.set((registration, endpoints + 1));
                self.endpoints == (network, peer)
            }

            fn authorizes_startup(&self, routes: &InstalledRoutes, binding: Binding) -> bool {
                let (registration, endpoints) = self.checks.get();
                self.checks.set((registration + 1, endpoints));
                self.routes == *routes && self.binding == binding
            }

            fn send(&mut self, bytes: &[u8], header_length: usize) -> Option<PacketDelivery> {
                assert_eq!((bytes, header_length), (&b"x"[..], 0));
                if self.pending.is_some() {
                    return None;
                }
                self.next += 1;
                let delivery = PacketDelivery {
                    generation: NonZeroU64::new(42).unwrap(),
                    sequence: NonZeroU64::new(self.next).unwrap(),
                };
                self.pending = Some(delivery);
                Some(delivery)
            }

            fn retire(&mut self, delivery: PacketDelivery) -> bool {
                if self.pending != Some(delivery) {
                    return false;
                }
                self.pending = None;
                true
            }
        }

        fn retire_frame(delivery: PacketDelivery) -> [u8; 18] {
            let mut frame = [0; 18];
            frame[..2].copy_from_slice(&[WIRE_VERSION, 2]);
            frame[2..10].copy_from_slice(&delivery.generation.get().to_le_bytes());
            frame[10..].copy_from_slice(&delivery.sequence.get().to_le_bytes());
            frame
        }

        struct Script<'a, 'b> {
            events: &'a mut [Delivery<'b>],
            authorized: &'a Cell<InstalledRoutes>,
            received: usize,
        }

        impl BootstrapIo for Script<'_, '_> {
            fn authorizes(&self, routes: &InstalledRoutes) -> bool {
                *routes == self.authorized.get()
            }

            fn receive_control(
                &mut self,
                routes: &InstalledRoutes,
                frame: &mut [u8],
            ) -> Option<ControlReceipt> {
                assert!(self.authorizes(routes));
                let event = self.events.get_mut(self.received)?;
                self.received += 1;
                Some(ControlReceipt {
                    endpoint: self.authorized.get().control_object,
                    receipt: event.receive(frame)?,
                })
            }

            fn reply(&mut self, routes: &InstalledRoutes, frame: &[u8]) -> bool {
                assert!(self.authorizes(routes));
                self.events[self.received - 1].reply(frame)
            }
        }

        let updater = Peer::from_task_token(UPDATER).unwrap();
        let stale_updater = Peer::from_task_token(UPDATER + (1 << 32)).unwrap();
        let launcher = Peer::from_task_token((11 << 32) + 5).unwrap();
        let install = Control::Install.encode(BINDING);
        let acquire = frame_for(ACQUIRE_BOUND, 1, 0, BINDING);
        let timer = Control::Timer.encode(BINDING);
        let drain = Control::Drain.encode(BINDING);
        let release = Control::Release.encode(BINDING);

        let mut forged = Delivery::new(UPDATER, &install);
        assert_eq!(
            serve_uninstalled(UPDATER, &mut forged),
            Err(DispatchError::InvalidFrame)
        );
        assert_eq!(forged.reply_len, 0);
        let mut absent = Delivery::new(UPDATER, &acquire);
        serve_uninstalled(UPDATER, &mut absent).unwrap();
        absent.assert_reply(1, Status::Unavailable, 0, &BINDING.encode());

        // Inert transport and delivered envelopes exercise the receiving code.
        // No fixture value is installed as native launch authority.
        let tick = Cell::new(2);
        let inert = Inert::default();
        let mut key = OwnerKey::new(ID);
        let identity = Dispatcher::from_launch(UPDATER).unwrap().updater;
        let (provider, admission) = Provider::bind(&mut key, identity, 10, &inert, || tick.get());
        let selected = Selected::new(provider, admission)
            .with_binding(BINDING)
            .unwrap();

        let guest = Peer::from_task_token((7 << 32) + 2).unwrap();
        let wrong_guest = Peer::from_task_token(guest.task_token() + (1 << 32)).unwrap();
        let scope = InstalledRoutes {
            guest,
            launcher,
            updater,
            control_object: NonZeroU64::new(17).unwrap(),
            reply_object: NonZeroU64::new(18).unwrap(),
            reply_token: NonZeroU64::new(5 << 32).unwrap(),
        };
        let authorized = Cell::new(scope);
        let mut route_only: Option<LaunchHandoff<'_, u64, &Inert, fn() -> u64, _>> = None;
        assert!(matches!(
            Startup::take_handoff(guest, &mut route_only),
            Err(StartupError::MissingHandoff)
        ));
        route_only = Some(LaunchHandoff::from_installed(
            scope,
            None,
            Script {
                events: &mut [],
                authorized: &authorized,
                received: 0,
            },
        ));
        let mut events = [
            Delivery::new(UPDATER, &acquire),
            Delivery::new(launcher.task_token() + (1 << 32), &install),
            Delivery::new(launcher.task_token(), &install),
            Delivery::new(launcher.task_token(), &install),
            Delivery::new(UPDATER, &acquire),
            Delivery::new(launcher.task_token(), &timer),
            Delivery::new(launcher.task_token(), &release),
            Delivery::new(launcher.task_token(), &drain),
            Delivery::new(launcher.task_token(), &release),
            Delivery::new(launcher.task_token(), &release),
        ];
        let route = Script {
            events: &mut events,
            authorized: &authorized,
            received: 0,
        };
        let mut handoff = Some(LaunchHandoff::from_installed(scope, Some(selected), route));
        assert!(matches!(
            Startup::take_handoff(guest, &mut route_only),
            Err(StartupError::MissingSelection)
        ));
        assert!(route_only.is_some());
        assert!(matches!(
            Startup::take_handoff(wrong_guest, &mut handoff),
            Err(StartupError::InvalidRoutes)
        ));
        for wrong_route in [
            InstalledRoutes {
                control_object: NonZeroU64::new(19).unwrap(),
                ..scope
            },
            InstalledRoutes {
                reply_object: NonZeroU64::new(19).unwrap(),
                ..scope
            },
        ] {
            authorized.set(wrong_route);
            assert!(matches!(
                Startup::take_handoff(guest, &mut handoff),
                Err(StartupError::InvalidRoutes)
            ));
        }
        authorized.set(scope);
        assert_eq!((inert.calls.get(), inert.fences.get()), (0, 0));
        {
            let mut service = Startup::take_handoff(guest, &mut handoff).unwrap();
            assert_eq!(
                service
                    .take_packet_port(BINDING, &mut None::<PacketAdapter>)
                    .err(),
                Some(PacketStartupError::MissingRegistration)
            );
            let checks = Cell::new((0, 0));
            let make_offer = |endpoints, binding| PacketAdapter {
                endpoints,
                routes: scope,
                binding,
                checks: &checks,
                next: 0,
                pending: None,
            };
            let mut packet_offer = Some(make_offer((guest, updater), BINDING));
            assert_eq!(
                service.take_packet_port(BINDING, &mut packet_offer).err(),
                Some(PacketStartupError::Lease(LeaseReadinessError::NotInstalled))
            );
            assert!(matches!(
                Startup::take_handoff(guest, &mut handoff),
                Err(StartupError::MissingHandoff)
            ));
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            assert_eq!(
                service.serve_once(),
                Err(ProjectionError::Dispatch(DispatchError::UnexpectedPeer))
            );
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Armed(10))));
            assert_eq!(service.serve_once(), Err(ProjectionError::InvalidSelection));
            assert_eq!(
                service.take_packet_port(BINDING, &mut packet_offer).err(),
                Some(PacketStartupError::Lease(LeaseReadinessError::Unavailable))
            );
            assert!(packet_offer.is_some());
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            let wrong_generation = Binding {
                operation: mrml_network_lease::StreamOperation {
                    provider_generation: NonZeroU64::new(ID.get() + 1).unwrap(),
                    ..BINDING.operation
                },
                ..BINDING
            };
            assert_eq!(
                service
                    .take_packet_port(wrong_generation, &mut packet_offer)
                    .err(),
                Some(PacketStartupError::Lease(
                    LeaseReadinessError::BindingMismatch
                ))
            );
            authorized.set(InstalledRoutes {
                reply_object: NonZeroU64::new(99).unwrap(),
                ..scope
            });
            assert_eq!(
                service.take_packet_port(BINDING, &mut packet_offer).err(),
                Some(PacketStartupError::InvalidRoutes)
            );
            authorized.set(scope);
            assert_eq!(checks.get(), (0, 0));
            assert!(packet_offer.is_some());

            for endpoints in [(wrong_guest, updater), (guest, stale_updater)] {
                let mut stale_offer = Some(make_offer(endpoints, BINDING));
                assert_eq!(
                    service.take_packet_port(BINDING, &mut stale_offer).err(),
                    Some(PacketStartupError::EndpointMismatch)
                );
                assert_eq!(stale_offer.unwrap().endpoints, endpoints);
            }
            let mut stale_registration = Some(make_offer((guest, updater), wrong_generation));
            assert_eq!(
                service
                    .take_packet_port(BINDING, &mut stale_registration)
                    .err(),
                Some(PacketStartupError::RegistrationMismatch)
            );
            assert_eq!(stale_registration.unwrap().binding, wrong_generation);
            assert_eq!(checks.get(), (3, 2));
            let mut port = service
                .take_packet_port(BINDING, &mut packet_offer)
                .unwrap();
            assert!(packet_offer.is_none());
            packet_offer = Some(make_offer((guest, updater), BINDING));
            assert_eq!(
                service.take_packet_port(BINDING, &mut packet_offer).err(),
                Some(PacketStartupError::AlreadyTaken)
            );
            assert!(packet_offer.is_some());
            assert_eq!(checks.get(), (4, 3));
            let frame = [WIRE_VERSION, 1, 0, b'x'];
            let PacketReply::Sent(first) = port.dispatch(&frame).unwrap() else {
                panic!("first packet")
            };
            assert_eq!(
                port.dispatch(&retire_frame(first)),
                Ok(PacketReply::Retired)
            );
            let PacketReply::Sent(second) = port.dispatch(&frame).unwrap() else {
                panic!("second packet")
            };

            tick.set(10);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Draining)));
            assert_eq!(
                service.serve_once(),
                Err(ProjectionError::Driver(DriverError::DrainPending))
            );
            inert.ack.set(true);
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Drained)));
            assert_eq!(service.serve_once(), Ok(Step::Released));
            assert_eq!(
                service.serve_once(),
                Err(ProjectionError::StaleNotification)
            );
            assert_eq!(port.dispatch(&frame), Ok(PacketReply::Refused));
            assert_eq!(
                port.dispatch(&retire_frame(first)),
                Ok(PacketReply::Refused)
            );
            assert_eq!(
                port.dispatch(&retire_frame(second)),
                Ok(PacketReply::Retired)
            );
            assert_eq!(
                port.dispatch(&retire_frame(second)),
                Ok(PacketReply::Refused)
            );
        }
        drop(handoff);
        events[0].assert_reply(1, Status::Unavailable, 0, &BINDING.encode());
        events[4].assert_reply(1, Status::Ready, 0, &BINDING.encode());
        assert_eq!(events[1].reply_len, 0);
        assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
    }



    #[test]
    fn hosted_startup_refuses_recycled_reply_token_before_consuming_offer() {
        use crate::guest_dispatch::startup::{
            BootstrapIo, ControlReceipt, InstalledRoutes, LaunchHandoff, Startup, StartupError,
        };
        use mrml_kernel::arch::x86_64::UserContext;
        use mrml_kernel::{Capability, ObjectId, PhysAddr, Priority, Rights, TaskId, TaskRuntime};

        struct Bootstrap<'a> {
            runtime: &'a TaskRuntime<3, 2>,
            launcher_control: Capability,
            updater_control: Capability,
        }

        impl BootstrapIo for Bootstrap<'_> {
            fn authorizes(&self, routes: &InstalledRoutes) -> bool {
                let control = ObjectId(routes.control_object.get());
                [
                    (routes.launcher, self.launcher_control, control),
                    (routes.updater, self.updater_control, control),
                    (
                        routes.guest,
                        Capability::from_token(routes.reply_token.get()),
                        ObjectId(routes.reply_object.get()),
                    ),
                ]
                .into_iter()
                .all(|(peer, handle, object)| {
                    self.runtime
                        .authorize_capability_exact(
                            TaskId::from_token(peer.task_token()),
                            handle,
                            Rights::SIGNAL,
                            object,
                        )
                        .is_ok()
                })
            }

            fn receive_control(
                &mut self,
                _: &InstalledRoutes,
                _: &mut [u8],
            ) -> Option<ControlReceipt> {
                panic!("startup admission must not receive")
            }

            fn reply(&mut self, _: &InstalledRoutes, _: &[u8]) -> bool {
                panic!("startup admission must not reply")
            }
        }

        let context =
            |root| UserContext::new(PhysAddr::new(root).unwrap(), 0x40_0000, 0x70_0000).unwrap();
        let mut runtime = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        let launcher = runtime
            .create(Priority::NORMAL, context(0x20_0000))
            .unwrap();
        let network = runtime
            .create_for_construction(Priority::NORMAL, context(0x30_0000))
            .unwrap();
        let updater = runtime
            .create(Priority::NORMAL, context(0x40_0000))
            .unwrap();
        let control = ObjectId(17);
        let reply_object = ObjectId(18);
        let mut signal = |task, object| {
            runtime
                .capabilities_mut(task)
                .unwrap()
                .insert(object, Rights::SIGNAL)
                .unwrap()
        };
        let launcher_control = signal(launcher, control);
        let updater_control = signal(updater, control);
        let stale_reply = signal(network, reply_object);
        runtime.revoke_capability(network, stale_reply).unwrap();
        let current_reply = runtime
            .capabilities_mut(network)
            .unwrap()
            .insert(reply_object, Rights::SIGNAL)
            .unwrap();
        assert_eq!(stale_reply.token() as u32, current_reply.token() as u32);
        assert_ne!(stale_reply, current_reply);
        assert_eq!(runtime.construction_pending(network), Ok(true));

        let peer = |task: TaskId| Peer::from_task_token(task.token()).unwrap();
        for (reply_token, accepts) in [(stale_reply, false), (current_reply, true)] {
            let scope = InstalledRoutes {
                guest: peer(network),
                launcher: peer(launcher),
                updater: peer(updater),
                control_object: NonZeroU64::new(control.0).unwrap(),
                reply_object: NonZeroU64::new(reply_object.0).unwrap(),
                reply_token: NonZeroU64::new(reply_token.token()).unwrap(),
            };
            let inert = Inert::default();
            let mut key = OwnerKey::new(ID);
            let identity = Dispatcher::from_launch(updater.token()).unwrap().updater;
            let (provider, admission) = Provider::bind(&mut key, identity, 10, &inert, || 2);
            let selection = Selected::new(provider, admission)
                .with_binding(BINDING)
                .unwrap();
            let bootstrap = Bootstrap {
                runtime: &runtime,
                launcher_control,
                updater_control,
            };
            let mut offer = Some(LaunchHandoff::from_installed(scope, Some(selection), bootstrap));

            let startup = Startup::take_handoff(scope.guest, &mut offer);
            if accepts {
                assert!(startup.is_ok());
                assert!(offer.is_none());
            } else {
                assert!(matches!(&startup, Err(StartupError::InvalidRoutes)));
                assert!(offer.is_some());
            }
            assert_eq!((inert.calls.get(), inert.fences.get()), (0, 0));
            drop(startup);
            drop(offer);
            assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
        }
        assert_eq!(runtime.current(), None);
        assert_eq!(runtime.construction_pending(network), Ok(true));
    }

    enum HostedKernelStartup {
        Restart,
        ReplyInboxFull,
        LauncherReleaseInboxFull,
        PacketJoinPaused,
        ObservePacketReadiness,
        ReleaseWithoutPacketPort,
        PacketRetiresFirst,
        ObserveStreamDrain,
        ObserveRetirementOrders,
        ObserveWithdrawal,
    }

    #[test]
    fn hosted_kernel_inbox_retires_and_restarts_with_fresh_authority() {
        exercise_hosted_kernel_startup(HostedKernelStartup::Restart);
    }

    #[test]
    fn hosted_startup_refuses_packet_port_if_ready_reply_is_not_delivered() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ReplyInboxFull);
    }

    #[test]
    fn hosted_kernel_inbox_keeps_adapter_after_packet_retires_before_drain() {
        exercise_hosted_kernel_startup(HostedKernelStartup::PacketRetiresFirst);
    }

    #[test]
    fn hosted_release_waits_for_launcher_inbox_capacity() {
        exercise_hosted_kernel_startup(HostedKernelStartup::LauncherReleaseInboxFull);
    }

    #[test]
    fn hosted_startup_resumes_paused_packet_join_with_same_offer() {
        exercise_hosted_kernel_startup(HostedKernelStartup::PacketJoinPaused);
    }

    #[test]
    fn hosted_packet_readiness_report_keeps_authority_at_the_owner() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ObservePacketReadiness);
    }

    #[test]
    fn hosted_startup_observes_release_without_a_packet_port() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ReleaseWithoutPacketPort);
    }

    #[test]
    fn hosted_sibling_stream_stays_ready_after_other_activation_closes() {
        use core::cell::RefCell;

        use crate::guest_dispatch::driver::Progress;
        use crate::guest_dispatch::projection::{Control, Step};
        use crate::guest_dispatch::startup::{
            BootstrapIo, ControlReceipt, InstalledRoutes, LaunchHandoff, ReleaseCompletion,
            Startup, StartupReleaseStatus,
        };

        struct Route<'a, 'frame> {
            scope: InstalledRoutes,
            event: &'a RefCell<Delivery<'frame>>,
            confirmation: &'a Cell<Option<ReleaseCompletion>>,
        }

        impl BootstrapIo for Route<'_, '_> {
            fn authorizes(&self, routes: &InstalledRoutes) -> bool {
                *routes == self.scope
            }

            fn receive_control(
                &mut self,
                routes: &InstalledRoutes,
                frame: &mut [u8],
            ) -> Option<ControlReceipt> {
                assert!(self.authorizes(routes));
                Some(ControlReceipt {
                    endpoint: self.scope.control_object,
                    receipt: self.event.borrow_mut().receive(frame)?,
                })
            }

            fn reply(&mut self, routes: &InstalledRoutes, frame: &[u8]) -> bool {
                assert!(self.authorizes(routes));
                self.event.borrow_mut().reply(frame)
            }

            fn poll_release_confirmation(
                &mut self,
                routes: &InstalledRoutes,
                completion: ReleaseCompletion,
            ) -> Option<ReleaseCompletion> {
                assert!(self.authorizes(routes));
                assert_eq!(self.confirmation.get(), Some(completion));
                self.confirmation.take()
            }
        }

        let nz = |value| NonZeroU64::new(value).unwrap();
        let peer = |generation: u64, slot| {
            Peer::from_task_token((generation << 32) | slot).unwrap()
        };
        let scopes = [0u64, 1].map(|index| InstalledRoutes {
            guest: peer(7, 2 + index),
            launcher: peer(11, 5 + index),
            updater: peer(3, index),
            control_object: nz(17 + 2 * index),
            reply_object: nz(18 + 2 * index),
            reply_token: nz((5 << 32) + index),
        });
        let bindings = [1, 2].map(|generation| Binding {
            operation: StreamOperation {
                provider_generation: nz(generation),
                stream: nz(3 + generation),
                ..BINDING.operation
            },
            circuit: nz(generation),
        });
        let transports = bindings.map(|binding| Inert {
            circuit: Some(binding.circuit),
            ..Inert::default()
        });
        let mut owners =
            bindings.map(|binding| OwnerKey::new(binding.operation.provider_generation));
        let install = bindings.map(|binding| Control::Install.encode(binding));
        let acquire = bindings.map(|binding| frame_for(ACQUIRE_BOUND, 1, 0, binding));
        let [first_scope, sibling_scope] = scopes;
        let [first_binding, sibling_binding] = bindings;
        let retire = frame_for(RETIRE, 2, 0, first_binding);
        let finish_retire = frame_for(RETIRE, 3, 0, first_binding);
        let drain = Control::Drain.encode(first_binding);
        let release = Control::Release.encode(first_binding);
        let read_sibling = frame_for(2, 2, 1, sibling_binding);
        let events = core::array::from_fn::<_, 2, _>(|index| {
            RefCell::new(Delivery::new(
                scopes[index].launcher.task_token(),
                &install[index],
            ))
        });
        let confirmations = [Cell::new(None), Cell::new(None)];
        let mut activations = owners
            .each_mut()
            .into_iter()
            .enumerate()
            .map(|(index, key)| {
                let scope = scopes[index];
                let updater = Dispatcher::from_launch(scope.updater.task_token())
                    .unwrap()
                    .updater;
                let (provider, admission) =
                    Provider::bind(key, updater, 10, &transports[index], || 2);
                let selected = Selected::new(provider, admission)
                    .with_binding(bindings[index])
                    .unwrap();
                let route = Route {
                    scope,
                    event: &events[index],
                    confirmation: &confirmations[index],
                };
                let mut offer = Some(LaunchHandoff::from_installed(scope, Some(selected), route));
                let mut startup = Startup::take_handoff(scope.guest, &mut offer).unwrap();
                assert_eq!(startup.serve_once(), Ok(Step::Owner(Progress::Armed(10))));
                *events[index].borrow_mut() =
                    Delivery::new(scope.updater.task_token(), &acquire[index]);
                assert_eq!(startup.serve_once(), Ok(Step::UpdaterReply));
                events[index]
                    .borrow()
                    .assert_reply(1, Status::Ready, 0, &bindings[index].encode());
                startup
            });
        let mut first = activations.next().unwrap();
        let mut sibling = activations.next().unwrap();

        assert_eq!(sibling.release_status(), StartupReleaseStatus::NotReleased);
        *events[0].borrow_mut() = Delivery::new(first_scope.updater.task_token(), &retire);
        assert_eq!(first.serve_once(), Ok(Step::UpdaterReply));
        events[0]
            .borrow()
            .assert_reply(2, Status::Pending, 0, &first_binding.encode());

        transports[0].ack.set(true);
        *events[0].borrow_mut() = Delivery::new(first_scope.launcher.task_token(), &drain);
        assert_eq!(first.serve_once(), Ok(Step::Owner(Progress::Drained)));
        *events[0].borrow_mut() = Delivery::new(first_scope.updater.task_token(), &finish_retire);
        assert_eq!(first.serve_once(), Ok(Step::UpdaterReply));
        events[0]
            .borrow()
            .assert_reply(3, Status::Ready, 0, &first_binding.encode());

        *events[0].borrow_mut() = Delivery::new(first_scope.launcher.task_token(), &release);
        assert_eq!(first.serve_once(), Ok(Step::Released));
        assert_eq!(
            first.release_status(),
            StartupReleaseStatus::AwaitingLauncherConfirmation
        );
        confirmations[0].set(Some(ReleaseCompletion {
            binding: first_binding,
            network: first_scope.guest,
            launcher: first_scope.launcher,
            updater: first_scope.updater,
            control_object: first_scope.control_object,
            reply_object: first_scope.reply_object,
        }));
        assert!(first.poll_release_completion());
        assert!(confirmations[0].get().is_none());

        for _ in 0..2 {
            assert_eq!(first.release_status(), StartupReleaseStatus::Confirmed);
            assert_eq!(sibling.release_status(), StartupReleaseStatus::NotReleased);
        }
        assert_eq!(
            (transports[0].fences.get(), transports[0].drain_polls.get()),
            (1, 2)
        );
        assert_eq!(
            (transports[1].fences.get(), transports[1].drain_polls.get()),
            (0, 0)
        );
        assert_eq!(transports[1].calls.get(), 0);

        *events[1].borrow_mut() = Delivery::new(sibling_scope.updater.task_token(), &read_sibling);
        assert_eq!(sibling.serve_once(), Ok(Step::UpdaterReply));
        let mut payload = sibling_binding.encode().to_vec();
        payload.push(17);
        events[1]
            .borrow()
            .assert_reply(2, Status::Ready, 1, &payload);
        assert_eq!(
            (transports[0].calls.get(), transports[1].calls.get()),
            (0, 1)
        );
    }

    #[test]
    fn hosted_snapshot_report_updates_after_stream_drain() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ObserveStreamDrain);
    }

    #[test]
    fn hosted_reports_independent_retirement_steps_across_successor() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ObserveRetirementOrders);
    }

    #[test]
    fn hosted_withdrawal_readout_waits_for_the_returned_directions() {
        exercise_hosted_kernel_startup(HostedKernelStartup::ObserveWithdrawal);
    }

    fn exercise_hosted_kernel_startup(scenario: HostedKernelStartup) {
        use core::cell::RefCell;

        use crate::{PacketLifecycleReport, PacketLifecycleSnapshotReport};
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::packet::{
            Delivery as PacketDelivery, InstalledPacketIo, PacketPort, PacketReply, WIRE_VERSION,
        };
        use crate::guest_dispatch::projection::{Control, LeaseReadinessError, ProjectionError, Step};
        use crate::guest_dispatch::startup::{
            BootstrapIo, ControlReceipt, InstalledRoutes, LaunchHandoff, PacketLifecycle,
            PacketLifecycleSnapshot, PacketStartup, PacketStartupError, ReleaseCompletion, Startup,
            StartupReleaseStatus,
        };
        use mrml_kernel::arch::x86_64::UserContext;
        use mrml_kernel::{
            Capability, Endpoint, FixedPeerBinding, FixedPeerDelivery, FixedPeerDirection,
            FixedPeerError, LauncherReceiptRoute, NetworkPacketDispatcher, ObjectId, PhysAddr,
            Priority, ReceivedMessage, Rights, TASK_INBOX_MESSAGES, TaskId, TaskRuntime,
            TaskRuntimeError,
        };

        type Runtime = TaskRuntime<3, 5>;

        struct Bootstrap<'a> {
            runtime: &'a RefCell<Runtime>,
            scope: InstalledRoutes,
            launcher_control: Capability,
            updater_control: Capability,
            reply: Endpoint,
            release_route: FixedPeerBinding,
            expected: ReleaseCompletion,
            pending_release: Option<FixedPeerDelivery>,
            release_publication: &'a Cell<Option<Result<FixedPeerDelivery, FixedPeerError>>>,
        }

        impl BootstrapIo for Bootstrap<'_> {
            fn authorizes(&self, routes: &InstalledRoutes) -> bool {
                if *routes != self.scope {
                    return false;
                }
                let runtime = self.runtime.borrow();
                let control = ObjectId(routes.control_object.get());
                [
                    (routes.launcher, self.launcher_control, control),
                    (routes.updater, self.updater_control, control),
                    (
                        routes.guest,
                        Capability::from_token(routes.reply_token.get()),
                        ObjectId(routes.reply_object.get()),
                    ),
                ]
                .into_iter()
                .all(|(peer, handle, object)| {
                    runtime
                        .authorize_capability_exact(
                            TaskId::from_token(peer.task_token()),
                            handle,
                            Rights::SIGNAL,
                            object,
                        )
                        .is_ok()
                })
            }

            fn receive_control(
                &mut self,
                routes: &InstalledRoutes,
                frame: &mut [u8],
            ) -> Option<ControlReceipt> {
                let envelope = self
                    .runtime
                    .borrow_mut()
                    .receive_ipc_envelope_bounded(
                        TaskId::from_token(routes.guest.task_token()),
                        frame.len(),
                        0,
                    )
                    .ok()?;
                let payload = envelope.message().payload();
                frame[..payload.len()].copy_from_slice(payload);
                Some(ControlReceipt {
                    endpoint: NonZeroU64::new(envelope.endpoint().0)?,
                    receipt: Receipt {
                        sender: envelope.sender().token(),
                        bytes: payload.len(),
                    },
                })
            }

            fn reply(&mut self, routes: &InstalledRoutes, frame: &[u8]) -> bool {
                self.authorizes(routes)
                    && self
                        .runtime
                        .borrow_mut()
                        .deliver_ipc(
                            TaskId::from_token(routes.guest.task_token()),
                            TaskId::from_token(routes.updater.task_token()),
                            &mut self.reply,
                            Capability::from_token(routes.reply_token.get()),
                            frame,
                            &[],
                        )
                        .is_ok()
            }
            fn poll_release_confirmation(
                &mut self,
                routes: &InstalledRoutes,
                completion: ReleaseCompletion,
            ) -> Option<ReleaseCompletion> {
                if !self.authorizes(routes) || completion != self.expected {
                    return None;
                }
                let mut bytes = [0; Binding::BYTES + 40];
                bytes[..Binding::BYTES].copy_from_slice(&completion.binding.encode());
                for (field, out) in [
                    completion.network.task_token(),
                    completion.launcher.task_token(),
                    completion.updater.task_token(),
                    completion.control_object.get(),
                    completion.reply_object.get(),
                ]
                .into_iter()
                .zip(bytes[Binding::BYTES..].chunks_exact_mut(8))
                {
                    out.copy_from_slice(&field.to_le_bytes());
                }
                let network = TaskId::from_token(routes.guest.task_token());
                let launcher = TaskId::from_token(routes.launcher.task_token());
                let mut runtime = self.runtime.borrow_mut();
                if runtime.current() == Some(network) && self.pending_release.is_none() {
                    let published =
                        runtime.deliver_fixed_peer(&mut self.release_route, network, &bytes, 0);
                    self.release_publication.set(Some(published));
                    self.pending_release = Some(published.ok()?);
                    return None;
                }
                if runtime.current() != Some(launcher) {
                    return None;
                }
                let delivery = self.pending_release?;
                let envelope = runtime
                    .receive_ipc_envelope_bounded(launcher, bytes.len(), 0)
                    .ok()?;
                let receipt = LauncherReceiptRoute::from_startup(
                    &runtime,
                    &mut self.release_route,
                    launcher,
                    network,
                    ObjectId(routes.control_object.get()),
                    ObjectId(routes.reply_object.get()),
                    &bytes,
                )
                .ok()?
                .confirm(&runtime, delivery, &envelope)
                .ok()?;
                assert_eq!(receipt.delivery(), delivery);
                self.pending_release = None;
                Some(completion)
            }
        }

        struct PacketAdapter<'a, 'binding> {
            runtime: &'a RefCell<Runtime>,
            dispatcher: &'a RefCell<NetworkPacketDispatcher<'binding>>,
            scope: InstalledRoutes,
            consumed: &'a RefCell<Option<ReceivedMessage>>,
            binding: Binding,
        }

        impl InstalledPacketIo for PacketAdapter<'_, '_> {
            fn authorizes(&self, network: Peer, peer: Peer) -> bool {
                self.dispatcher.borrow().authorizes_network(
                    &self.runtime.borrow(),
                    TaskId::from_token(network.task_token()),
                    TaskId::from_token(peer.task_token()),
                )
            }

            fn authorizes_startup(&self, routes: &InstalledRoutes, binding: Binding) -> bool {
                *routes == self.scope && binding == self.binding
            }

            fn send(&mut self, bytes: &[u8], header_length: usize) -> Option<PacketDelivery> {
                let mut runtime = self.runtime.borrow_mut();
                if runtime.current()?.token() != self.scope.guest.task_token() {
                    return None;
                }
                let delivery = self
                    .dispatcher
                    .borrow_mut()
                    .send(&mut runtime, bytes, header_length)
                    .ok()?;
                Some(PacketDelivery {
                    generation: NonZeroU64::new(delivery.generation())?,
                    sequence: NonZeroU64::new(delivery.sequence())?,
                })
            }

            fn retire(&mut self, delivery: PacketDelivery) -> bool {
                let mut consumed = self.consumed.borrow_mut();
                let Some(envelope) = consumed.as_ref() else {
                    return false;
                };
                if self
                    .dispatcher
                    .borrow_mut()
                    .retire_consumed(
                        &self.runtime.borrow(),
                        delivery.generation.get(),
                        delivery.sequence.get(),
                        envelope,
                    )
                    .is_err()
                {
                    return false;
                }
                consumed.take();
                true
            }
        }

        let context =
            |root| UserContext::new(PhysAddr::new(root).unwrap(), 0x40_0000, 0x70_0000).unwrap();
        let mut runtime = Runtime::new(1000, 1).unwrap();
        let launcher = runtime
            .create(Priority::NORMAL, context(0x20_0000))
            .unwrap();
        let network = runtime
            .create(Priority::NORMAL, context(0x30_0000))
            .unwrap();
        let mut updater = runtime
            .create(Priority::NORMAL, context(0x40_0000))
            .unwrap();
        let control_object = ObjectId(17);
        let reply_object = ObjectId(18);
        let packet_object = ObjectId(19);
        let reverse_object = ObjectId(20);
        let runtime = RefCell::new(runtime);
        runtime.borrow_mut().start();
        let mut old_request = None;
        let mut old_retire: Option<(NonZeroU64, [u8; 18])> = None;
        let mut retired_observation: Option<(_, PacketLifecycleReport)> = None;
        let mut withdrawal_record: Option<(_, [FixedPeerDirection; 2])> = None;
        let observe_retirement_orders =
            matches!(scenario, HostedKernelStartup::ObserveRetirementOrders);
        let observe_withdrawal = matches!(scenario, HostedKernelStartup::ObserveWithdrawal);
        let check_refusals = !observe_retirement_orders && !observe_withdrawal;
        for (generation, data) in [(ID.get(), b'x'), (ID.get() + 1, b'y')] {
            let binding = Binding {
                operation: StreamOperation {
                    provider_generation: NonZeroU64::new(generation).unwrap(),
                    ..BINDING.operation
                },
                ..BINDING
            };
            let capability = |task, object, rights| {
                runtime
                    .borrow_mut()
                    .capabilities_mut(task)
                    .unwrap()
                    .insert(object, rights)
                    .unwrap()
            };
            let launcher_control = capability(launcher, control_object, Rights::SIGNAL);
            let updater_control = capability(updater, control_object, Rights::SIGNAL);
            let reply = capability(network, reply_object, Rights::SIGNAL);
            let packet_control = capability(launcher, packet_object, Rights::CONTROL);
            let packet_signal = capability(network, packet_object, Rights::SIGNAL);
            let reverse_control = capability(launcher, reverse_object, Rights::CONTROL);
            let reverse_signal = capability(updater, reverse_object, Rights::SIGNAL);
            let control_owner = capability(launcher, control_object, Rights::CONTROL);
            let reply_owner = capability(launcher, reply_object, Rights::CONTROL);
            let release_route = runtime
                .borrow()
                .install_fixed_peer(
                    launcher,
                    FixedPeerDirection::new(
                        launcher,
                        Endpoint::new(control_object),
                        launcher_control,
                        control_owner,
                    ),
                    FixedPeerDirection::new(
                        network,
                        Endpoint::new(reply_object),
                        reply,
                        reply_owner,
                    ),
                )
                .unwrap();
            let mut pair = runtime
                .borrow()
                .install_fixed_peer(
                    launcher,
                    FixedPeerDirection::new(
                        network,
                        Endpoint::new(packet_object),
                        packet_signal,
                        packet_control,
                    ),
                    FixedPeerDirection::new(
                        updater,
                        Endpoint::new(reverse_object),
                        reverse_signal,
                        reverse_control,
                    ),
                )
                .unwrap();

            let packet_route = pair.route_id();
            let scope = InstalledRoutes {
                guest: Peer::from_task_token(network.token()).unwrap(),
                launcher: Peer::from_task_token(launcher.token()).unwrap(),
                updater: Peer::from_task_token(updater.token()).unwrap(),
                control_object: NonZeroU64::new(17).unwrap(),
                reply_object: NonZeroU64::new(18).unwrap(),
                reply_token: NonZeroU64::new(reply.token()).unwrap(),
            };
            let consumed = RefCell::new(None);
            let dispatcher =
                NetworkPacketDispatcher::from_startup(&runtime.borrow(), network, Some(&mut pair))
                    .unwrap();
            let dispatcher = RefCell::new(dispatcher);
            let packet_offer = || PacketAdapter {
                runtime: &runtime,
                dispatcher: &dispatcher,
                scope,
                consumed: &consumed,
                binding,
            };
            let mut adapter = Some(packet_offer());
            let inert = Inert::default();
            let mut key = OwnerKey::new(binding.operation.provider_generation);
            let identity = Dispatcher::from_launch(updater.token()).unwrap().updater;
            let now = Cell::new(2);
            let clock_reads = Cell::new(0);
            let (provider, admission) = Provider::bind(&mut key, identity, 10, &inert, || {
                clock_reads.set(clock_reads.get() + 1);
                now.get()
            });
            let selected = Selected::new(provider, admission)
                .with_binding(binding)
                .unwrap();
            let release_publication = Cell::new(None);
            let bootstrap = Bootstrap {
                runtime: &runtime,
                scope,
                launcher_control,
                updater_control,
                reply: Endpoint::new(reply_object),
                release_route,
                expected: ReleaseCompletion {
                    binding,
                    network: scope.guest,
                    launcher: scope.launcher,
                    updater: scope.updater,
                    control_object: scope.control_object,
                    reply_object: scope.reply_object,
                },
                pending_release: None,
                release_publication: &release_publication,
            };
            let mut offer = Some(LaunchHandoff::from_installed(
                scope,
                Some(selected),
                bootstrap,
            ));
            let mut service = Startup::take_handoff(scope.guest, &mut offer).unwrap();
            if check_refusals {
                assert_eq!(
                    service.take_packet_port(binding, &mut adapter).err(),
                    Some(PacketStartupError::Lease(LeaseReadinessError::NotInstalled)),
                );
            }

            let mut control = Endpoint::new(control_object);
            let mut post = |sender, handle, bytes: &[u8]| {
                runtime
                    .borrow_mut()
                    .deliver_ipc(sender, network, &mut control, handle, bytes, &[])
                    .unwrap();
            };
            post(
                launcher,
                launcher_control,
                &Control::Install.encode(binding),
            );
            runtime.borrow_mut().yield_current().unwrap();
            assert_eq!(runtime.borrow().current(), Some(network));
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Armed(10))));
            let expect_reply = |sequence, status: Status, binding: Binding| {
                let reply = runtime
                    .borrow_mut()
                    .receive_ipc_envelope_bounded(updater, FRAME_BYTES, 0)
                    .unwrap();
                assert_eq!((reply.sender(), reply.endpoint()), (network, reply_object));
                assert_eq!(
                    reply.message().payload()[..HEADER_BYTES],
                    header(status as u8, sequence, 0)
                );
                assert_eq!(reply.message().payload()[HEADER_BYTES..], binding.encode());
            };
            if let Some((stale_updater, stale_handle)) = old_request {
                assert!(
                    runtime
                        .borrow_mut()
                        .deliver_ipc(
                            stale_updater,
                            network,
                            &mut Endpoint::new(control_object),
                            stale_handle,
                            &frame_for(ACQUIRE_BOUND, 1, 0, BINDING),
                            &[],
                        )
                        .is_err()
                );
                post(
                    updater,
                    updater_control,
                    &frame_for(ACQUIRE_BOUND, 1, 0, BINDING),
                );
                assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(1, Status::Refused, BINDING);
            }
            let resume = |task| {
                for _ in 0..3 {
                    if runtime.borrow().current() == Some(task) {
                        return;
                    }
                    runtime.borrow_mut().yield_current().unwrap();
                }
                assert_eq!(runtime.borrow().current(), Some(task));
            };
            let acquire = frame_for(ACQUIRE_BOUND, 1, 0, binding);
            if matches!(scenario, HostedKernelStartup::ReleaseWithoutPacketPort) {
                let activity = || {
                    (
                        clock_reads.get(),
                        inert.calls.get(),
                        inert.fences.get(),
                        inert.drain_polls.get(),
                        release_publication.get(),
                        runtime.borrow().peek_ipc_shape(launcher),
                    )
                };
                let observe = |owner: &Startup<'_, _, _, _, _>, expected| {
                    let before = activity();
                    assert_eq!(owner.release_status(), expected);
                    assert_eq!(owner.release_status(), expected);
                    assert_eq!(activity(), before);
                };

                post(updater, updater_control, &acquire);
                assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(1, Status::Ready, binding);
                observe(&service, StartupReleaseStatus::NotReleased);

                post(updater, updater_control, &frame_for(RETIRE, 2, 0, binding));
                assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(2, Status::Pending, binding);
                inert.ack.set(true);
                post(launcher, launcher_control, &Control::Drain.encode(binding));
                assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Drained)));
                post(updater, updater_control, &frame_for(RETIRE, 3, 0, binding));
                assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(3, Status::Ready, binding);

                post(
                    launcher,
                    launcher_control,
                    &Control::Release.encode(binding),
                );
                assert_eq!(service.serve_once(), Ok(Step::Released));
                observe(&service, StartupReleaseStatus::AwaitingLauncherConfirmation);
                assert_eq!(release_publication.get(), None);
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(launcher),
                    Err(TaskRuntimeError::InboxEmpty)
                ));

                assert!(!service.poll_release_completion());
                assert!(matches!(release_publication.get(), Some(Ok(_))));
                assert!(runtime.borrow().peek_ipc_shape(launcher).is_ok());
                observe(&service, StartupReleaseStatus::AwaitingLauncherConfirmation);
                resume(launcher);
                assert!(service.poll_release_completion());
                observe(&service, StartupReleaseStatus::Confirmed);
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(launcher),
                    Err(TaskRuntimeError::InboxEmpty)
                ));
                assert!(adapter.is_some());
                assert!(consumed.borrow().is_none());
                return;
            }
            if matches!(
                scenario,
                HostedKernelStartup::PacketJoinPaused | HostedKernelStartup::ObservePacketReadiness
            ) {
                let Err((mut startup, error)) = service.with_packet_port(binding, &mut adapter)
                else {
                    panic!("the installed startup joined before the updater acquired its lease");
                };
                assert_eq!(
                    error,
                    PacketStartupError::Lease(LeaseReadinessError::Unavailable)
                );
                assert_eq!(adapter.as_ref().map(|offer| offer.binding), Some(binding));
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(updater),
                    Err(TaskRuntimeError::InboxEmpty)
                ));

                post(updater, updater_control, &acquire);
                assert_eq!(startup.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(1, Status::Ready, binding);
                let mut owner = startup
                    .with_packet_port(binding, &mut adapter)
                    .ok()
                    .unwrap();
                assert!(adapter.is_none());
                assert_eq!(
                    owner.lifecycle(),
                    PacketLifecycle::Running {
                        delivery_pending: false,
                    }
                );
                if matches!(scenario, HostedKernelStartup::ObservePacketReadiness) {
                    let report = |owner: Option<&PacketStartup<'_, _, _, _, _, _>>| {
                        PacketLifecycleSnapshotReport::from_observation(
                            owner.map(PacketStartup::lifecycle_snapshot),
                        )
                    };
                    let known = report(Some(&owner));
                    assert_eq!(
                        report(None).to_string(),
                        "phase=unavailable pending_delivery=unknown transport_drain_pending=unknown updater_retirement_reply_pending=unknown",
                    );
                    assert_eq!(
                        known.to_string(),
                        "phase=running pending_delivery=false transport_drain_pending=false updater_retirement_reply_pending=false",
                    );

                    // A read-only report still describes the local state at
                    // the deadline. The send path checks the live lease.
                    let before_expiry = clock_reads.get();
                    now.set(10);
                    assert_eq!(report(Some(&owner)), known);
                    assert_eq!(clock_reads.get(), before_expiry);
                    let send = [WIRE_VERSION, 1, 1, b'h', data];
                    assert_eq!(owner.dispatch_packet(&send), Ok(PacketReply::Refused));
                    assert_eq!(clock_reads.get(), before_expiry + 1);
                    assert_eq!(report(Some(&owner)), known);
                    assert!(consumed.borrow().is_none());
                    assert!(matches!(
                        runtime.borrow().peek_ipc_shape(updater),
                        Err(mrml_kernel::TaskRuntimeError::InboxEmpty)
                    ));
                    assert_eq!((inert.calls.get(), inert.fences.get()), (0, 0));
                }
                assert_eq!((inert.calls.get(), inert.fences.get()), (0, 0));
                return;
            }
            if matches!(scenario, HostedKernelStartup::ReplyInboxFull) {
                // Reuse the installed reply capability. Only the real kernel
                // inbox capacity prevents delivery of the acquire response.
                let filler = [0xa5];
                let mut endpoint = Endpoint::new(reply_object);
                for _ in 0..TASK_INBOX_MESSAGES {
                    runtime
                        .borrow_mut()
                        .deliver_ipc(network, updater, &mut endpoint, reply, &filler, &[])
                        .unwrap();
                }
                assert!(matches!(
                    runtime.borrow_mut().deliver_ipc(
                        network,
                        updater,
                        &mut endpoint,
                        reply,
                        &filler,
                        &[]
                    ),
                    Err(TaskRuntimeError::InboxFull)
                ));
                post(updater, updater_control, &acquire);
                assert_eq!(
                    service.serve_once(),
                    Err(ProjectionError::Dispatch(DispatchError::ReplyUncertain))
                );
                assert_eq!(
                    service.take_packet_port(binding, &mut adapter).err(),
                    Some(PacketStartupError::Lease(LeaseReadinessError::Unavailable))
                );
                assert!(adapter.is_some());

                for _ in 0..TASK_INBOX_MESSAGES {
                    let queued = runtime
                        .borrow_mut()
                        .receive_ipc_envelope_bounded(updater, FRAME_BYTES, 0)
                        .unwrap();
                    assert_eq!(
                        (queued.sender(), queued.endpoint()),
                        (network, reply_object)
                    );
                    assert_eq!(queued.message().payload(), &filler);
                }
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(updater),
                    Err(TaskRuntimeError::InboxEmpty)
                ));
                post(
                    updater,
                    updater_control,
                    &frame_for(ACQUIRE_BOUND, 2, 0, binding),
                );
                assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
                expect_reply(2, Status::Retired, binding);
                assert!(adapter.is_some());
                assert_eq!((inert.calls.get(), inert.fences.get()), (0, 1));
                return;
            }
            if check_refusals {
                // The same live updater can signal the packet endpoint, but that
                // endpoint cannot carry a control request into Startup.
                runtime
                    .borrow_mut()
                    .deliver_ipc(
                        updater,
                        network,
                        &mut Endpoint::new(reverse_object),
                        reverse_signal,
                        &acquire,
                        &[],
                    )
                    .unwrap();
                assert_eq!(service.serve_once(), Err(ProjectionError::Receive));
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(updater),
                    Err(mrml_kernel::TaskRuntimeError::InboxEmpty)
                ));
            }
            post(updater, updater_control, &acquire);
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            expect_reply(1, Status::Ready, binding);

            let mut service = service
                .with_packet_port(binding, &mut adapter)
                .ok()
                .unwrap();
            assert_eq!(
                service.lifecycle(),
                PacketLifecycle::Running {
                    delivery_pending: false,
                }
            );
            let activation = (scope, packet_route, binding);
            let observe = |expected, owner: Option<&PacketStartup<'_, _, _, _, _, _>>| {
                PacketLifecycleReport::from_observation(
                    owner
                        .filter(|_| expected == activation)
                        .map(PacketStartup::lifecycle),
                )
            };
            let owner_counters = || {
                (
                    inert.calls.get(),
                    inert.fences.get(),
                    inert.drain_polls.get(),
                    inert.ack.get(),
                    clock_reads.get(),
                )
            };
            let observed_updater = updater;
            let snapshot_activity = || {
                let retained = consumed.borrow();
                let packet_identity = retained
                    .as_ref()
                    .map(|envelope| (envelope.sender(), envelope.endpoint(), envelope.sequence()));
                let runtime = runtime.borrow();
                (
                    owner_counters(),
                    packet_identity,
                    release_publication.get(),
                    runtime.current(),
                    runtime.peek_ipc_shape(network),
                    runtime.peek_ipc_shape(observed_updater),
                    runtime.peek_ipc_shape(launcher),
                )
            };
            let check_withdrawal = |record: &Option<(_, [FixedPeerDirection; 2])>, expected| {
                let before = snapshot_activity();
                for _ in 0..2 {
                    let status = match record {
                        Some((recorded, _)) if *recorded == activation => "Withdrawn",
                        _ => "Not yet observed",
                    };
                    assert_eq!(status, expected);
                    assert_eq!(snapshot_activity(), before);
                }
            };
            if observe_withdrawal {
                check_withdrawal(&withdrawal_record, "Not yet observed");
            }
            let check_snapshot = |expected_activation,
                                  owner: Option<&PacketStartup<'_, _, _, _, _, _>>,
                                  (phase, packet, drain, reply)| {
                if observe_retirement_orders {
                    let before = snapshot_activity();
                    for _ in 0..2 {
                        let snapshot = owner
                            .filter(|_| expected_activation == activation)
                            .map(PacketStartup::lifecycle_snapshot);
                        let report = PacketLifecycleSnapshotReport::from_observation(snapshot);
                        assert_eq!(
                            report.to_string(),
                            format!(
                                "phase={phase} pending_delivery={packet} transport_drain_pending={drain} updater_retirement_reply_pending={reply}"
                            ),
                        );
                        assert_eq!(snapshot_activity(), before);
                    }
                }
            };
            check_snapshot(
                activation,
                Some(&service),
                ("running", "false", "false", "false"),
            );
            if let Some((retired, previous_report)) = retired_observation {
                let before = owner_counters();
                assert_ne!(retired, activation);
                assert_eq!(
                    observe(retired, Some(&service)).to_string(),
                    "phase=unavailable pending_delivery=unknown"
                );
                assert_eq!(
                    observe(activation, Some(&service)).to_string(),
                    "phase=running pending_delivery=false"
                );
                assert_eq!(
                    previous_report.to_string(),
                    "phase=ready-to-return pending_delivery=false"
                );
                check_snapshot(
                    retired,
                    Some(&service),
                    ("unavailable", "unknown", "unknown", "unknown"),
                );
                assert_eq!(owner_counters(), before);
            }
            let send = [WIRE_VERSION, 1, 1, b'h', data];
            let PacketReply::Sent(delivery) = service.dispatch_packet(&send).unwrap() else {
                panic!("authenticated packet was refused");
            };
            assert_eq!(
                service.lifecycle(),
                PacketLifecycle::Running {
                    delivery_pending: true,
                }
            );
            assert_eq!(
                observe(activation, Some(&service)).to_string(),
                "phase=running pending_delivery=true"
            );
            check_snapshot(
                activation,
                Some(&service),
                ("running", "true", "false", "false"),
            );
            if check_refusals {
                assert_eq!(service.dispatch_packet(&send), Ok(PacketReply::Refused));
            }
            let retire_frame = |sequence: u64| {
                let mut frame = [0; 18];
                frame[..2].copy_from_slice(&[WIRE_VERSION, 2]);
                frame[2..10].copy_from_slice(&delivery.generation.get().to_le_bytes());
                frame[10..].copy_from_slice(&sequence.to_le_bytes());
                frame
            };
            let exact = retire_frame(delivery.sequence.get());
            if check_refusals {
                assert_eq!(service.dispatch_packet(&exact), Ok(PacketReply::Refused));
            }
            resume(updater);
            if check_refusals {
                assert_eq!(service.dispatch_packet(&exact), Ok(PacketReply::Refused));
            }
            let envelope = runtime
                .borrow_mut()
                .receive_ipc_envelope_bounded(updater, 2, 0)
                .unwrap();
            assert_eq!(
                (envelope.sender(), envelope.endpoint()),
                (network, packet_object)
            );
            assert_eq!(envelope.sequence(), delivery.sequence.get());
            assert_eq!(envelope.message().payload(), &[b'h', data]);
            consumed.replace(Some(envelope));
            if let Some((old_generation, old_frame)) = old_retire {
                assert_ne!(old_generation, delivery.generation);
                assert_eq!(
                    service.dispatch_packet(&old_frame),
                    Ok(PacketReply::Refused)
                );
            }
            if check_refusals {
                assert_eq!(
                    service.dispatch_packet(&retire_frame(delivery.sequence.get() + 1)),
                    Ok(PacketReply::Refused)
                );
            }

            post(updater, updater_control, &frame_for(RETIRE, 2, 0, binding));
            resume(network);
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            check_snapshot(
                activation,
                Some(&service),
                ("stopping", "true", "true", "true"),
            );
            expect_reply(2, Status::Pending, binding);
            {
                let before = owner_counters();
                let retained = consumed.borrow();
                let envelope = retained.as_ref().unwrap();
                for _ in 0..2 {
                    assert_eq!(
                        service.lifecycle_snapshot(),
                        PacketLifecycleSnapshot {
                            lifecycle: PacketLifecycle::Stopping {
                                delivery_pending: true,
                            },
                            transport_drain_pending: true,
                            updater_retirement_reply_pending: true,
                        }
                    );
                }
                assert_eq!(envelope.sequence(), delivery.sequence.get());
                assert_eq!(envelope.message().payload(), &[b'h', data]);
                assert_eq!(owner_counters(), before);
            }
            if check_refusals {
                post(
                    launcher,
                    launcher_control,
                    &Control::Release.encode(binding),
                );
                assert_eq!(
                    service.serve_once(),
                    Err(ProjectionError::PacketRetirementPending)
                );
            }

            let packet_retires_first = matches!(scenario, HostedKernelStartup::PacketRetiresFirst)
                || (observe_retirement_orders && generation == ID.get());
            if packet_retires_first {
                resume(updater);
                assert_eq!(service.dispatch_packet(&exact), Ok(PacketReply::Retired));
                assert!(consumed.borrow().is_none());
                assert_eq!(
                    service.lifecycle_snapshot(),
                    PacketLifecycleSnapshot {
                        lifecycle: PacketLifecycle::Stopping {
                            delivery_pending: false,
                        },
                        transport_drain_pending: true,
                        updater_retirement_reply_pending: true,
                    }
                );
                check_snapshot(
                    activation,
                    Some(&service),
                    ("stopping", "false", "true", "true"),
                );
                resume(network);
                if check_refusals {
                    post(
                        launcher,
                        launcher_control,
                        &Control::Release.encode(binding),
                    );
                    assert_eq!(
                        service.serve_once(),
                        Err(ProjectionError::Driver(DriverError::DrainPending))
                    );
                    assert!(!service.poll_release_completion());
                    assert!(matches!(
                        runtime.borrow().peek_ipc_shape(launcher),
                        Err(TaskRuntimeError::InboxEmpty)
                    ));
                    let Err(still_owned) = service.into_retired_io() else {
                        panic!("packet retirement returned the adapter before stream drain");
                    };
                    service = still_owned;
                }
            }


            let observe_stream_drain = generation == ID.get()
                && matches!(scenario, HostedKernelStartup::ObserveStreamDrain);
            let check_drain_report = |owner: &PacketStartup<'_, _, _, _, _, _>, expected| {
                let counters = owner_counters();
                let retained = consumed.borrow();
                let envelope = retained.as_ref().unwrap();
                for _ in 0..2 {
                    let report =
                        PacketLifecycleSnapshotReport::from_observation(Some(
                            owner.lifecycle_snapshot(),
                        ));
                    assert_eq!(report.to_string(), expected);
                    assert!(matches!(
                        runtime.borrow().peek_ipc_shape(updater),
                        Err(TaskRuntimeError::InboxEmpty)
                    ));
                }
                assert_eq!(owner_counters(), counters);
                assert_eq!(envelope.sequence(), delivery.sequence.get());
                assert_eq!(envelope.message().payload(), &[b'h', data]);
            };
            if observe_stream_drain {
                check_drain_report(
                    &service,
                    concat!(
                        "phase=stopping pending_delivery=true ",
                        "transport_drain_pending=true updater_retirement_reply_pending=true"
                    ),
                );
            }

            inert.ack.set(true);
            post(launcher, launcher_control, &Control::Drain.encode(binding));
            assert_eq!(service.serve_once(), Ok(Step::Owner(Progress::Drained)));
            if observe_stream_drain {
                check_drain_report(
                    &service,
                    concat!(
                        "phase=stopping pending_delivery=true ",
                        "transport_drain_pending=false updater_retirement_reply_pending=true"
                    ),
                );
            }
            let pending_packet = if packet_retires_first {
                "false"
            } else {
                "true"
            };
            check_snapshot(
                activation,
                Some(&service),
                ("stopping", pending_packet, "false", "true"),
            );
            let stopping = PacketLifecycle::Stopping {
                delivery_pending: !packet_retires_first,
            };
            assert_eq!(
                service.lifecycle_snapshot(),
                PacketLifecycleSnapshot {
                    lifecycle: stopping,
                    transport_drain_pending: false,
                    updater_retirement_reply_pending: true,
                }
            );
            post(updater, updater_control, &frame_for(RETIRE, 3, 0, binding));
            assert_eq!(service.serve_once(), Ok(Step::UpdaterReply));
            if observe_retirement_orders {
                assert!(runtime.borrow().peek_ipc_shape(updater).is_ok());
                check_snapshot(
                    activation,
                    Some(&service),
                    ("stopping", pending_packet, "false", "false"),
                );
            }
            expect_reply(3, Status::Ready, binding);
            assert_eq!(
                service.lifecycle_snapshot(),
                PacketLifecycleSnapshot {
                    lifecycle: stopping,
                    transport_drain_pending: false,
                    updater_retirement_reply_pending: false,
                }
            );
            if !packet_retires_first {
                if check_refusals {
                    post(
                        launcher,
                        launcher_control,
                        &Control::Release.encode(binding),
                    );
                    assert_eq!(
                        service.serve_once(),
                        Err(ProjectionError::PacketRetirementPending)
                    );
                    assert!(!service.poll_release_completion());
                    let Err(still_owned) = service.into_retired_io() else {
                        panic!("a pending packet released its adapter");
                    };
                    service = still_owned;
                }
                resume(updater);
                assert_eq!(service.dispatch_packet(&exact), Ok(PacketReply::Retired));
                if check_refusals {
                    assert_eq!(service.dispatch_packet(&exact), Ok(PacketReply::Refused));
                }
            }
            check_snapshot(
                activation,
                Some(&service),
                ("stopping", "false", "false", "false"),
            );
            assert_eq!(
                service.lifecycle(),
                PacketLifecycle::Stopping {
                    delivery_pending: false,
                }
            );
            resume(network);
            if check_refusals {
                assert_eq!(service.dispatch_packet(&send), Ok(PacketReply::Refused));
            }

            post(
                launcher,
                launcher_control,
                &Control::Release.encode(binding),
            );
            assert_eq!(service.serve_once(), Ok(Step::Released));
            let mut owner = Some(service);
            check_snapshot(
                activation,
                owner.as_ref(),
                ("awaiting-launcher-confirmation", "false", "false", "false"),
            );
            let before = owner_counters();
            let awaiting = observe(activation, owner.as_ref());
            for _ in 0..2 {
                assert_eq!(observe(activation, owner.as_ref()), awaiting);
                assert_eq!(
                    awaiting.to_string(),
                    "phase=awaiting-launcher-confirmation pending_delivery=false"
                );
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(launcher),
                    Err(TaskRuntimeError::InboxEmpty)
                ));
            }
            assert_eq!(owner_counters(), before);

            let release_backpressure = generation == ID.get()
                && matches!(scenario, HostedKernelStartup::LauncherReleaseInboxFull);
            if release_backpressure {
                let filler = [0xa5];
                let mut endpoint = Endpoint::new(reply_object);
                for _ in 0..TASK_INBOX_MESSAGES {
                    runtime
                        .borrow_mut()
                        .deliver_ipc(network, launcher, &mut endpoint, reply, &filler, &[])
                        .unwrap();
                }
                assert!(!owner.as_mut().unwrap().poll_release_completion());
                assert_eq!(
                    release_publication.get(),
                    Some(Err(FixedPeerError::Runtime(TaskRuntimeError::InboxFull)))
                );
                assert_eq!(observe(activation, owner.as_ref()), awaiting);
                let Err(service) = owner.take().unwrap().into_retired_io() else {
                    panic!("a full Launcher inbox released the adapter");
                };
                owner = Some(service);

                resume(launcher);
                for _ in 0..TASK_INBOX_MESSAGES {
                    let queued = runtime
                        .borrow_mut()
                        .receive_ipc_envelope_bounded(launcher, filler.len(), 0)
                        .unwrap();
                    assert_eq!(
                        (queued.sender(), queued.endpoint()),
                        (network, reply_object)
                    );
                    assert_eq!(queued.message().payload(), &filler);
                }
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(launcher),
                    Err(TaskRuntimeError::InboxEmpty)
                ));
                resume(network);
            }

            let service = owner.as_mut().unwrap();
            assert!(!service.poll_release_completion());
            assert!(!service.poll_release_completion());
            let publication = release_publication.get();
            if release_backpressure || observe_retirement_orders {
                assert!(matches!(publication, Some(Ok(_))));
            }
            if observe_retirement_orders {
                assert!(runtime.borrow().peek_ipc_shape(launcher).is_ok());
                check_snapshot(
                    activation,
                    Some(service),
                    ("awaiting-launcher-confirmation", "false", "false", "false"),
                );
            }
            let Err(service) = owner.take().unwrap().into_retired_io() else {
                panic!("an unconfirmed release returned its adapter");
            };
            owner = Some(service);
            assert_eq!(observe(activation, owner.as_ref()), awaiting);

            resume(launcher);
            let service = owner.as_mut().unwrap();
            assert!(service.poll_release_completion());
            assert!(service.poll_release_completion());
            if release_backpressure || observe_retirement_orders {
                assert_eq!(release_publication.get(), publication);
                assert!(matches!(
                    runtime.borrow().peek_ipc_shape(launcher),
                    Err(TaskRuntimeError::InboxEmpty)
                ));
            }
            assert_eq!(service.lifecycle(), PacketLifecycle::ReadyToReturn);
            let before = owner_counters();
            check_snapshot(
                activation,
                owner.as_ref(),
                ("ready-to-return", "false", "false", "false"),
            );
            let ready = observe(activation, owner.as_ref());
            assert_eq!(
                ready.to_string(),
                "phase=ready-to-return pending_delivery=false"
            );
            assert_eq!(
                awaiting.to_string(),
                "phase=awaiting-launcher-confirmation pending_delivery=false"
            );
            assert_eq!(inert.fences.get(), 1);
            if observe_withdrawal {
                check_withdrawal(&withdrawal_record, "Not yet observed");
            }
            let returned = owner.take().unwrap().into_retired_io().ok().unwrap();
            check_snapshot(
                activation,
                owner.as_ref(),
                ("unavailable", "unknown", "unknown", "unknown"),
            );
            assert!(returned.authorizes(scope.guest, scope.updater));
            if observe_withdrawal {
                check_withdrawal(&withdrawal_record, "Not yet observed");
            }
            for _ in 0..2 {
                assert_eq!(
                    observe(activation, owner.as_ref()).to_string(),
                    "phase=unavailable pending_delivery=unknown"
                );
            }
            assert_eq!(owner_counters(), before);

            for (task, handle) in [
                (launcher, packet_control),
                (launcher, reverse_control),
                (launcher, control_owner),
                (launcher, reply_owner),
                (launcher, launcher_control),
                (network, packet_signal),
                (network, reply),
            ] {
                runtime
                    .borrow_mut()
                    .revoke_capability(task, handle)
                    .unwrap();
            }
            assert!(!returned.authorizes(scope.guest, scope.updater));
            resume(network);

            // Park the surviving hosted tasks so the normal idle dispatch
            // can retire the updater without entering a guest context.
            resume(launcher);
            let Err(launcher_wait) = runtime.borrow_mut().receive_or_block_current().unwrap()
            else {
                panic!("hosted inbox was not empty");
            };
            assert_eq!(runtime.borrow().current(), Some(network));
            let Err(network_wait) = runtime.borrow_mut().receive_or_block_current().unwrap() else {
                panic!("hosted inbox was not empty");
            };
            assert_eq!(runtime.borrow().current(), Some(updater));
            let terminated = runtime.borrow_mut().terminate_current().unwrap();
            let mut active = runtime.borrow_mut();
            let idle = active.dispatch_after_termination(terminated).unwrap();
            active.consume_idle_dispatch(idle).unwrap();
            active.cancel_blocked_receive(launcher_wait).unwrap();
            active.cancel_blocked_receive(network_wait).unwrap();
            if generation == ID.get() {
                let replacement = active.create(Priority::NORMAL, context(0x50_0000)).unwrap();
                assert_eq!(replacement.token() as u32, updater.token() as u32);
                assert_ne!(replacement, updater);
                drop(active);
                if check_refusals {
                    let replacement_peer = Peer::from_task_token(replacement.token()).unwrap();
                    let mut stale = Some(packet_offer());
                    assert!(
                        PacketPort::take_installed(scope.guest, replacement_peer, &mut stale)
                            .is_none()
                    );
                    assert!(stale.is_some());
                    old_request = Some((updater, updater_control));
                    old_retire = Some((delivery.generation, exact));
                }
                updater = replacement;
                runtime.borrow_mut().start();
                assert_eq!(runtime.borrow().current(), Some(launcher));
            } else {
                drop(active);
            }

            // Launcher recovers the original route only after Network has
            // returned its adapter and the receiver has retired the packet.
            drop(dispatcher);
            let mut packet_slot = Some(pair);
            if observe_withdrawal {
                check_withdrawal(&withdrawal_record, "Not yet observed");
                assert_eq!(
                    packet_slot.as_ref().map(FixedPeerBinding::route_id),
                    Some(packet_route)
                );
            }
            let directions = runtime
                .borrow()
                .withdraw_fixed_peer(&mut packet_slot, packet_route)
                .unwrap();
            assert!(packet_slot.is_none());
            if observe_withdrawal {
                withdrawal_record = Some((activation, directions));
                check_withdrawal(&withdrawal_record, "Withdrawn");
                assert!(packet_slot.is_none());
            }
            if check_refusals {
                assert!(matches!(
                    runtime
                        .borrow()
                        .withdraw_fixed_peer(&mut packet_slot, packet_route),
                    Err(FixedPeerError::StaleDelivery)
                ));
            }
            retired_observation = Some((activation, ready));
        }
    }
}
