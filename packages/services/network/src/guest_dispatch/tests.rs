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
    calls: Cell<usize>,
    fences: Cell<usize>,
    drain_polls: Cell<usize>,
    ack: Cell<bool>,
}

impl IsolatedDuplex<u64> for &Inert {
    fn circuit(&self) -> NonZeroU64 {
        ID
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
        let now = || clock.get();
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
        assert_eq!(driver.poll(&handle), Ok(Progress::Draining));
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
    fn startup_moves_the_exact_route_once_and_keeps_custody_until_drain() {
        use crate::guest_dispatch::driver::{DriverError, Progress};
        use crate::guest_dispatch::projection::{
            Control, LeaseReadinessError, ProjectionError, Step,
        };
        use crate::guest_dispatch::startup::{
            BootstrapIo, InstalledRoutes, LaunchHandoff, PacketStartupError, Startup, StartupError,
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

            fn receive(&mut self, routes: &InstalledRoutes, frame: &mut [u8]) -> Option<Receipt> {
                assert!(self.authorizes(routes));
                let event = self.events.get_mut(self.received)?;
                self.received += 1;
                event.receive(frame)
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
}
