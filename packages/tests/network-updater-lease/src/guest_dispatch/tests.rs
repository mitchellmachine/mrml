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
}
