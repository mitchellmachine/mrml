//! Classic three-hop loopback relay fixture. State advances across the 509-byte cell boundary.
use super::super::auth0003::{self, Link};
use super::{Error, FIXED_CELL, TlsClientStream, TlsServerStream, ntor};
use crate::tor_sha1::Sha1;
use mrml_crypto::{aes128_encrypt_block, erase_secret_bytes};
use mrml_tor::wire::{MAX_RELAY_DATA, RELAY_BODY_LEN, RelayMessage};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
struct Direction {
    key: [u8; 16],
    position: u64,
    digest: Sha1,
}
impl Drop for Direction {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.key);
    }
}
impl Direction {
    fn new(key: &[u8], seed: &[u8]) -> Self {
        let mut digest = Sha1::new();
        digest.update(seed);
        Self {
            key: key.try_into().unwrap(),
            position: 0,
            digest,
        }
    }
    fn crypt(&mut self, body: &mut [u8]) {
        let mut rest = body;
        while !rest.is_empty() {
            let offset = (self.position % 16) as usize;
            let block =
                aes128_encrypt_block(&self.key, &u128::from(self.position / 16).to_be_bytes());
            let take = (16 - offset).min(rest.len());
            for (a, b) in rest[..take].iter_mut().zip(&block[offset..]) {
                *a ^= *b;
            }
            self.position += take as u64;
            rest = &mut rest[take..];
        }
    }
    fn encode(&mut self, id: u32, outer: u8, cmd: u8, data: &[u8]) -> [u8; FIXED_CELL] {
        self.encode_message(
            id,
            outer,
            RelayMessage {
                command: cmd,
                stream: u16::from(matches!(cmd, 1..=4)),
                data,
            },
        )
    }

    fn encode_message(
        &mut self,
        id: u32,
        outer: u8,
        message: RelayMessage<'_>,
    ) -> [u8; FIXED_CELL] {
        let mut f = [0; FIXED_CELL];
        f[..4].copy_from_slice(&id.to_be_bytes());
        f[4] = outer;
        message.encode((&mut f[5..]).try_into().unwrap()).unwrap();
        self.digest.update(&f[5..]);
        f[10..14].copy_from_slice(&self.digest.clone().finalize()[..4]);
        self.crypt(&mut f[5..]);
        f
    }
    fn decode<'a>(
        &mut self,
        id: u32,
        outer: u8,
        cmd: u8,
        f: &'a mut [u8; FIXED_CELL],
    ) -> Result<&'a [u8], Error> {
        self.decode_message(id, outer, Some((cmd, u16::from(matches!(cmd, 1..=4)))), f)
            .map(|message| message.data)
    }

    fn decode_message<'a>(
        &mut self,
        id: u32,
        outer: u8,
        expected: Option<(u8, u16)>,
        f: &'a mut [u8; FIXED_CELL],
    ) -> Result<RelayMessage<'a>, Error> {
        if f[..4] != id.to_be_bytes() || f[4] != outer {
            return Err(Error::Cell);
        }
        self.crypt(&mut f[5..]);
        let tag: [u8; 4] = f[10..14].try_into().unwrap();
        f[10..14].fill(0);
        let mut candidate = self.digest.clone();
        candidate.update(&f[5..]);
        let message = RelayMessage::decode(f[5..].try_into().unwrap()).map_err(|_| Error::Cell)?;
        if tag != candidate.clone().finalize()[..4]
            || expected.is_some_and(|pair| pair != (message.command, message.stream))
        {
            return Err(Error::Cell);
        }
        self.digest = candidate;
        Ok(message)
    }
}
fn read_frame(mut read: impl FnMut(&mut [u8]) -> usize) -> [u8; FIXED_CELL] {
    let mut f = [0; FIXED_CELL];
    let mut rest = &mut f[..];
    while !rest.is_empty() {
        let n = read(rest);
        assert_ne!(n, 0);
        rest = &mut rest[n..];
    }
    f
}
fn directions(keys: &[u8; 92]) -> (Direction, Direction) {
    (
        Direction::new(&keys[40..56], &keys[..20]),
        Direction::new(&keys[56..72], &keys[20..40]),
    )
}

mod circuit_sendme {
    use super::*;
    use core::{cell::Cell, num::NonZeroU16, task::Poll};
    use mrml_tor::Error as TorError;
    use mrml_tor::sendme::{
        LegacyCircuitFlow, LegacyDeliveryHop, LegacyPackageWindow, LegacySendmeHop,
        LegacyStreamDelivery, encode_v1,
    };

    const CIRCUIT: u32 = 0x8000_0007;
    const RELAY: u8 = 3;
    const SENDME: u8 = 5;

    struct FixtureHop<'a> {
        directions: (Direction, Direction),
        accepted: &'a Cell<Option<[u8; FIXED_CELL]>>,
        blocked: &'a Cell<bool>,
        pending_sendme: Option<(u16, Option<[u8; 23]>, [u8; FIXED_CELL])>,
        control_prefix: Option<&'a Cell<Option<[u8; 13]>>>,
    }

    impl LegacySendmeHop for FixtureHop<'_> {
        type Cell = [u8; FIXED_CELL];

        fn poll_commit_data(
            &mut self,
            message: RelayMessage<'_>,
        ) -> Result<Poll<[u8; 20]>, TorError> {
            if self.blocked.get() {
                return Ok(Poll::Pending);
            }
            assert!(self.accepted.take().is_none());
            let frame = self.directions.0.encode_message(CIRCUIT, RELAY, message);
            self.accepted.set(Some(frame));
            Ok(Poll::Ready(self.directions.0.digest.clone().finalize()))
        }

        fn authenticate_relay<'cell>(
            &mut self,
            cell: &'cell mut Self::Cell,
        ) -> Result<RelayMessage<'cell>, TorError> {
            self.directions
                .1
                .decode_message(CIRCUIT, RELAY, None, cell)
                .map_err(|_| TorError::Protocol)
        }
    }

    impl LegacyDeliveryHop for FixtureHop<'_> {
        fn received_digest(&self) -> [u8; 20] {
            self.directions.1.digest.clone().finalize()
        }

        fn poll_commit_sendme(&mut self, message: RelayMessage<'_>) -> Result<Poll<()>, TorError> {
            assert_eq!(message.command, SENDME);
            let payload = if message.stream == 0 {
                Some(message.data.try_into().unwrap())
            } else {
                assert!(message.data.is_empty());
                None
            };
            let frame = if let Some((stream, held, frame)) = self.pending_sendme {
                assert_eq!((message.stream, payload), (stream, held));
                frame
            } else {
                self.directions.0.encode_message(CIRCUIT, RELAY, message)
            };
            if self.blocked.get() {
                let prefix = frame[..13].try_into().unwrap();
                if let Some(progress) = self.control_prefix
                    && progress.get().is_none()
                {
                    progress.set(Some(prefix));
                }
                self.pending_sendme = Some((message.stream, payload, frame));
                return Ok(Poll::Pending);
            }
            assert!(self.accepted.take().is_none());
            self.accepted.set(Some(frame));
            self.pending_sendme = None;
            Ok(Poll::Ready(()))
        }
    }

    fn fixture<'a>(
        accepted: &'a Cell<Option<[u8; FIXED_CELL]>>,
        blocked: &'a Cell<bool>,
    ) -> (LegacyPackageWindow<FixtureHop<'a>>, (Direction, Direction)) {
        let keys = [37; 92];
        let hop = FixtureHop {
            directions: directions(&keys),
            accepted,
            blocked,
            pending_sendme: None,
            control_prefix: None,
        };
        (LegacyPackageWindow::new(hop), directions(&keys))
    }

    fn send_data(
        window: &mut LegacyPackageWindow<FixtureHop<'_>>,
        relay: &mut Direction,
        accepted: &Cell<Option<[u8; FIXED_CELL]>>,
        count: usize,
    ) -> [u8; 20] {
        for marker in 0..count {
            let data = (marker as u64).to_be_bytes();
            let message = RelayMessage {
                command: 2,
                stream: 1,
                data: &data,
            };
            assert_eq!(window.poll_data(message), Ok(Poll::Ready(())));
            let mut frame = accepted.take().unwrap();
            let received = relay
                .decode_message(CIRCUIT, RELAY, Some((2, 1)), &mut frame)
                .unwrap();
            assert_eq!(received.data, data);
        }
        relay.digest.clone().finalize()
    }

    fn acknowledgement(
        relay: &mut Direction,
        circuit: u32,
        stream: u16,
        digest: &[u8; 20],
    ) -> [u8; FIXED_CELL] {
        relay.encode_message(
            circuit,
            RELAY,
            RelayMessage {
                command: SENDME,
                stream,
                data: &encode_v1(digest),
            },
        )
    }

    fn deliver_data(
        flow: &mut LegacyCircuitFlow<FixtureHop<'_>>,
        peer: &mut Direction,
        count: usize,
    ) {
        for index in 0..count {
            let data = (index as u64).to_be_bytes();
            let mut frame = peer.encode_message(
                CIRCUIT,
                RELAY,
                RelayMessage {
                    command: 2,
                    stream: 1,
                    data: &data,
                },
            );
            assert_eq!(flow.receive(&mut frame).unwrap().unwrap().data, data);
        }
    }

    fn established_stream<'a>(
        accepted: &'a Cell<Option<[u8; FIXED_CELL]>>,
        blocked: &'a Cell<bool>,
        selected: NonZeroU16,
        reply_id: u16,
    ) -> (
        LegacyCircuitFlow<FixtureHop<'a>>,
        (Direction, Direction),
        [u8; FIXED_CELL],
    ) {
        let keys = [37; 92];
        let (mut forward, backward) = directions(&keys);
        let (mut peer_forward, mut peer_backward) = directions(&keys);
        let begin = RelayMessage {
            command: 1,
            stream: selected.get(),
            data: b"offline.example:443\0",
        };
        let mut cell = forward.encode_message(CIRCUIT, RELAY, begin);
        peer_forward
            .decode_message(CIRCUIT, RELAY, Some((1, selected.get())), &mut cell)
            .unwrap();
        let connected = peer_backward.encode_message(
            CIRCUIT,
            RELAY,
            RelayMessage {
                command: 4,
                stream: reply_id,
                data: &[],
            },
        );
        let flow = LegacyCircuitFlow::new(FixtureHop {
            directions: (forward, backward),
            accepted,
            blocked,
            pending_sendme: None,
            control_prefix: None,
        });
        (flow, (peer_forward, peer_backward), connected)
    }

    fn stream_data(peer: &mut Direction, stream: u16, payload: &[u8]) -> [u8; FIXED_CELL] {
        peer.encode_message(
            CIRCUIT,
            RELAY,
            RelayMessage {
                command: 2,
                stream,
                data: payload,
            },
        )
    }

    #[test]
    fn legacy_stream_sendme_waits_for_flush_and_completes_before_circuit_sendme() {
        let accepted = Cell::new(None);
        let blocked = Cell::new(false);
        let id = NonZeroU16::new(7).unwrap();
        let (mut flow, (mut peer_forward, mut peer_backward), mut connected) =
            established_stream(&accepted, &blocked, id, id.get());
        let mut stream = LegacyStreamDelivery::on_connected(&mut flow, id, &mut connected).unwrap();
        let payload = [0x42; MAX_RELAY_DATA];
        for _ in 0..50 {
            let mut cell = stream_data(&mut peer_backward, id.get(), &payload);
            assert_eq!(stream.receive(&mut cell).unwrap().unwrap().data, payload);
        }
        assert_eq!(stream.deliver_credit(), 450);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(false)));
        stream.note_flushed(40 * MAX_RELAY_DATA).unwrap();
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(false)));

        stream.note_flushed(1).unwrap();
        blocked.set(true);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Pending));
        assert_eq!(stream.deliver_credit(), 450);
        assert!(accepted.get().is_none());
        for _ in 0..50 {
            let mut cell = stream_data(&mut peer_backward, id.get(), &payload);
            stream.receive(&mut cell).unwrap();
        }
        assert_eq!(stream.deliver_credit(), 400);
        assert_eq!(stream.circuit_deliver_credit(), 900);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Pending));

        blocked.set(false);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(true)));
        let mut cell = accepted.take().unwrap();
        let sent = peer_forward
            .decode_message(CIRCUIT, RELAY, Some((SENDME, id.get())), &mut cell)
            .unwrap();
        assert!(sent.data.is_empty());
        assert_eq!(stream.deliver_credit(), 450);
        assert_eq!(stream.circuit_deliver_credit(), 900);

        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(true)));
        let mut cell = accepted.take().unwrap();
        let sent = peer_forward
            .decode_message(CIRCUIT, RELAY, Some((SENDME, 0)), &mut cell)
            .unwrap();
        assert_eq!(
            sent.data,
            encode_v1(&peer_backward.digest.clone().finalize())
        );
        assert_eq!(stream.deliver_credit(), 450);
        assert_eq!(stream.circuit_deliver_credit(), 1_000);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(false)));

        stream.note_flushed(60 * MAX_RELAY_DATA - 1).unwrap();
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(true)));
        let mut cell = accepted.take().unwrap();
        let sent = peer_forward
            .decode_message(CIRCUIT, RELAY, Some((SENDME, id.get())), &mut cell)
            .unwrap();
        assert!(sent.data.is_empty());
        assert_eq!(stream.deliver_credit(), 500);
        assert_eq!(stream.poll_sendme(), Ok(Poll::Ready(false)));
    }

    #[test]
    fn legacy_stream_delivery_rejects_substitution_and_unsolicited_credit() {
        let accepted = Cell::new(None);
        let blocked = Cell::new(false);
        let id = NonZeroU16::new(7).unwrap();
        let (mut flow, _, mut connected) =
            established_stream(&accepted, &blocked, id, id.get() + 1);
        assert!(matches!(
            LegacyStreamDelivery::on_connected(&mut flow, id, &mut connected),
            Err(TorError::Protocol)
        ));
        assert_eq!(flow.poll_sendme(), Err(TorError::Cancelled));

        let (mut flow, (_, mut peer), mut connected) =
            established_stream(&accepted, &blocked, id, id.get());
        let stream = LegacyStreamDelivery::on_connected(&mut flow, id, &mut connected).unwrap();
        // A second grant remains invalid even when the first guard's Drop did not run.
        core::mem::forget(stream);
        let mut repeated = peer.encode_message(
            CIRCUIT,
            RELAY,
            RelayMessage {
                command: 4,
                stream: id.get(),
                data: &[],
            },
        );
        assert!(matches!(
            LegacyStreamDelivery::on_connected(&mut flow, id, &mut repeated),
            Err(TorError::Protocol)
        ));

        for wrong_stream in [false, true] {
            let (mut flow, (_, mut peer), mut connected) =
                established_stream(&accepted, &blocked, id, id.get());
            let mut stream =
                LegacyStreamDelivery::on_connected(&mut flow, id, &mut connected).unwrap();
            let mut cell = if wrong_stream {
                stream_data(&mut peer, id.get() + 1, b"other stream")
            } else {
                peer.encode_message(
                    CIRCUIT,
                    RELAY,
                    RelayMessage {
                        command: SENDME,
                        stream: id.get(),
                        data: &[],
                    },
                )
            };
            assert!(matches!(stream.receive(&mut cell), Err(TorError::Protocol)));
            assert_eq!(stream.poll_sendme(), Err(TorError::Cancelled));
            assert!(accepted.get().is_none());
        }
    }

    #[test]
    fn legacy_stream_delivery_fences_a_pending_offer_when_owner_drops_it() {
        let accepted = Cell::new(None);
        let blocked = Cell::new(true);
        let id = NonZeroU16::new(7).unwrap();
        let (mut flow, (_, mut peer), mut connected) =
            established_stream(&accepted, &blocked, id, id.get());
        let mut stream = LegacyStreamDelivery::on_connected(&mut flow, id, &mut connected).unwrap();
        for _ in 0..50 {
            let mut cell = stream_data(&mut peer, id.get(), b"held");
            assert_eq!(stream.receive(&mut cell).unwrap().unwrap().data, b"held");
        }
        stream.note_flushed(50 * b"held".len()).unwrap();
        assert_eq!(stream.poll_sendme(), Ok(Poll::Pending));
        assert_eq!(stream.deliver_credit(), 450);
        drop(stream);
        blocked.set(false);
        assert_eq!(flow.poll_sendme(), Err(TorError::Cancelled));
        assert!(accepted.get().is_none());
    }

    #[test]
    fn circuit_sendme_deliver_handoff_preserves_checkpoint_and_credits_once() {
        let accepted = Cell::new(None);
        let blocked = Cell::new(false);
        let prefix = Cell::new(None);
        let (forward, backward) = directions(&[37; 92]);
        let mut flow = LegacyCircuitFlow::new(FixtureHop {
            directions: (backward, forward),
            accepted: &accepted,
            blocked: &blocked,
            pending_sendme: None,
            control_prefix: Some(&prefix),
        });
        let peer_accepted = Cell::new(None);
        let peer_blocked = Cell::new(false);
        let (mut peer, _) = fixture(&peer_accepted, &peer_blocked);
        let data = RelayMessage {
            command: 2,
            stream: 1,
            data: b"delivery",
        };
        for group in 0..2 {
            for _ in 0..100 {
                assert_eq!(peer.poll_data(data), Ok(Poll::Ready(())));
                let mut frame = peer_accepted.take().unwrap();
                assert_eq!(flow.receive(&mut frame).unwrap().unwrap().data, data.data);
            }
            assert_eq!(flow.deliver_credit(), 900 - 100 * group);
            blocked.set(true);
            assert_eq!(flow.poll_sendme(), Ok(Poll::Pending));
            assert!(prefix.get().is_some());
            assert!(accepted.get().is_none());
        }
        let sent_prefix = prefix.get().unwrap();
        assert_eq!(flow.poll_sendme(), Ok(Poll::Pending));
        assert_eq!(prefix.get(), Some(sent_prefix));
        assert_eq!(flow.deliver_credit(), 800);

        blocked.set(false);
        assert_eq!(flow.poll_sendme(), Ok(Poll::Ready(true)));
        let mut first = accepted.take().unwrap();
        assert_eq!(&first[..sent_prefix.len()], &sent_prefix);
        assert!(peer.receive(&mut first).unwrap().is_none());
        assert_eq!(peer.available(), 900);
        assert_eq!(flow.deliver_credit(), 900);

        assert_eq!(flow.poll_sendme(), Ok(Poll::Ready(true)));
        assert!(
            peer.receive(&mut accepted.take().unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(peer.available(), 1_000);
        assert_eq!(flow.deliver_credit(), 1_000);
        assert_eq!(flow.poll_sendme(), Ok(Poll::Ready(false)));
        assert!(accepted.get().is_none());
    }

    #[test]
    fn circuit_sendme_deliver_window_stops_on_overrun_or_explicit_fence() {
        for fence in [false, true] {
            let accepted = Cell::new(None);
            let blocked = Cell::new(true);
            let (forward, backward) = directions(&[37; 92]);
            let mut flow = LegacyCircuitFlow::new(FixtureHop {
                directions: (backward, forward),
                accepted: &accepted,
                blocked: &blocked,
                pending_sendme: None,
                control_prefix: None,
            });
            let (mut peer, _) = directions(&[37; 92]);
            deliver_data(&mut flow, &mut peer, if fence { 100 } else { 1_000 });
            let remaining = if fence { 900 } else { 0 };
            assert_eq!(flow.deliver_credit(), remaining);
            let mut stream_sendme = peer.encode_message(
                CIRCUIT,
                RELAY,
                RelayMessage {
                    command: SENDME,
                    stream: 1,
                    data: &[],
                },
            );
            assert_eq!(flow.receive(&mut stream_sendme).unwrap().unwrap().stream, 1);
            assert_eq!(flow.deliver_credit(), remaining);

            assert_eq!(flow.poll_sendme(), Ok(Poll::Pending));
            if fence {
                flow.fence();
            } else {
                let mut excess = peer.encode_message(
                    CIRCUIT,
                    RELAY,
                    RelayMessage {
                        command: 2,
                        stream: 1,
                        data: b"excess",
                    },
                );
                assert!(matches!(flow.receive(&mut excess), Err(TorError::Protocol)));
            }
            blocked.set(false);
            assert_eq!(flow.poll_sendme(), Err(TorError::Cancelled));
            assert!(accepted.get().is_none());
            assert_eq!(flow.package_credit(), 0);
            assert_eq!(flow.deliver_credit(), 0);
        }
    }

    #[test]
    fn circuit_sendme_deliver_rejects_data_outside_selected_circuit_or_hop() {
        for wrong_hop in [false, true] {
            let accepted = Cell::new(None);
            let blocked = Cell::new(false);
            let (forward, backward) = directions(&[37; 92]);
            let mut flow = LegacyCircuitFlow::new(FixtureHop {
                directions: (backward, forward),
                accepted: &accepted,
                blocked: &blocked,
                pending_sendme: None,
                control_prefix: None,
            });
            let (mut peer, _) = directions(&[37; 92]);
            deliver_data(&mut flow, &mut peer, 99);
            assert_eq!(flow.deliver_credit(), 901);
            assert_eq!(flow.poll_sendme(), Ok(Poll::Ready(false)));
            if wrong_hop {
                peer.key = [38; 16];
            }
            let circuit = if wrong_hop { CIRCUIT } else { CIRCUIT + 1 };
            let mut frame = peer.encode_message(
                circuit,
                RELAY,
                RelayMessage {
                    command: 2,
                    stream: 1,
                    data: b"other",
                },
            );
            assert!(matches!(flow.receive(&mut frame), Err(TorError::Protocol)));
            assert_eq!(flow.poll_sendme(), Err(TorError::Cancelled));
            assert!(accepted.get().is_none());
        }
    }

    #[test]
    fn circuit_sendme_unblocks_only_after_ordered_authenticated_credit() {
        let accepted = Cell::new(None);
        let blocked = Cell::new(true);
        let (mut window, (mut forward, mut backward)) = fixture(&accepted, &blocked);
        let message = RelayMessage {
            command: 2,
            stream: 1,
            data: b"wait",
        };
        assert_eq!(window.poll_data(message), Ok(Poll::Pending));
        assert_eq!(window.available(), 1_000);
        assert!(accepted.take().is_none());
        blocked.set(false);

        let digests: [[u8; 20]; 10] =
            std::array::from_fn(|_| send_data(&mut window, &mut forward, &accepted, 100));
        // Independent SHA-1 of the seed and the first hundred zero-digest bodies.
        assert_eq!(
            digests[0],
            [
                0xda, 0x05, 0x00, 0x85, 0x27, 0x9e, 0x60, 0x6c, 0xd8, 0x73, 0xb0, 0xf0, 0x31, 0x8c,
                0xcd, 0x16, 0x24, 0x78, 0x0d, 0x23,
            ]
        );
        assert_eq!(window.available(), 0);
        assert_eq!(window.poll_data(message), Ok(Poll::Pending));
        assert!(accepted.take().is_none());

        let mut stream = acknowledgement(&mut backward, CIRCUIT, 1, &digests[0]);
        assert_eq!(window.receive(&mut stream).unwrap().unwrap().stream, 1);
        assert_eq!(window.available(), 0);

        let mut first = acknowledgement(&mut backward, CIRCUIT, 0, &digests[0]);
        assert!(window.receive(&mut first).unwrap().is_none());
        assert_eq!(window.available(), 100);
        let wrapped = send_data(&mut window, &mut forward, &accepted, 100);
        assert_eq!(window.available(), 0);
        for digest in digests[1..].iter().chain(core::iter::once(&wrapped)) {
            let mut cell = acknowledgement(&mut backward, CIRCUIT, 0, digest);
            assert!(window.receive(&mut cell).unwrap().is_none());
        }
        assert_eq!(window.available(), 1_000);

        let mut replay = acknowledgement(&mut backward, CIRCUIT, 0, &digests[0]);
        assert!(matches!(
            window.receive(&mut replay),
            Err(TorError::Protocol)
        ));
        assert_eq!(window.available(), 0);
    }

    #[test]
    fn circuit_sendme_refuses_wrong_circuit_hop_digest_and_sequence() {
        for case in 0..5 {
            let accepted = Cell::new(None);
            let blocked = Cell::new(false);
            let (mut window, (mut forward, mut backward)) = fixture(&accepted, &blocked);
            let first = send_data(&mut window, &mut forward, &accepted, 100);
            let second = send_data(&mut window, &mut forward, &accepted, 100);
            let mut wrong_digest = first;
            wrong_digest[19] ^= 1;
            let mut other_hop = Direction::new(&[38; 16], &[37; 20]);
            let mut cell = match case {
                0 => acknowledgement(&mut backward, CIRCUIT + 1, 0, &first),
                1 => acknowledgement(&mut other_hop, CIRCUIT, 0, &first),
                2 => acknowledgement(&mut backward, CIRCUIT, 0, &wrong_digest),
                3 => acknowledgement(&mut backward, CIRCUIT, 0, &second),
                _ => backward.encode_message(
                    CIRCUIT,
                    RELAY,
                    RelayMessage {
                        command: SENDME,
                        stream: 0,
                        data: &[],
                    },
                ),
            };
            assert!(matches!(window.receive(&mut cell), Err(TorError::Protocol)));
            assert_eq!(window.available(), 0);
            assert!(matches!(
                window.receive(&mut cell),
                Err(TorError::Cancelled)
            ));
        }
    }
}

mod outbound_consumer {
    use super::*;
    use core::{
        cell::Cell,
        num::{NonZeroU16, NonZeroU64},
        task::Poll,
    };
    use mrml_tor::{
        CircuitTransport, Connect, ConsumerSlot, Destination, Error as StreamError, Isolation,
        OutboundStream,
    };

    struct EchoCircuit<'a> {
        admission: Connect<'a, u64>,
        time: &'a Cell<u64>,
        blocked: &'a Cell<bool>,
        closed: &'a Cell<bool>,
        client: (Direction, Direction),
        relay: (Direction, Direction),
        circuit: u32,
        pending: Option<[u8; FIXED_CELL]>,
        expected: u8,
        fenced: bool,
    }

    impl<'a> EchoCircuit<'a> {
        fn new(
            admission: Connect<'a, u64>,
            circuit: u32,
            time: &'a Cell<u64>,
            blocked: &'a Cell<bool>,
            closed: &'a Cell<bool>,
        ) -> Self {
            let keys = [u8::try_from(circuit).unwrap(); 92];
            Self {
                admission,
                time,
                blocked,
                closed,
                circuit,
                client: directions(&keys),
                relay: directions(&keys),
                pending: None,
                expected: 0,
                fenced: false,
            }
        }
    }

    impl CircuitTransport for EchoCircuit<'_> {
        type Time = u64;

        fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
            *request == self.admission
        }
        fn now(&mut self) -> Result<u64, StreamError> {
            Ok(self.time.get())
        }
        fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), StreamError> {
            output.copy_from_slice(&[0, 1]);
            Ok(())
        }
        fn poll_send(
            &mut self,
            deadline: u64,
            message: RelayMessage<'_>,
        ) -> Result<Poll<()>, StreamError> {
            assert!(!self.fenced);
            assert_eq!(deadline, self.admission.deadline);
            if self.blocked.get() || self.pending.is_some() {
                return Ok(Poll::Pending);
            }
            assert_eq!(message.stream, 1);
            let mut cell = self
                .client
                .0
                .encode(self.circuit, 3, message.command, message.data);
            let data = self
                .relay
                .0
                .decode(self.circuit, 3, message.command, &mut cell)
                .map_err(|_| StreamError::Protocol)?;
            let (reply, data) = match message.command {
                1 => {
                    // The local isolation label is not serialized.
                    let destination = self.admission.destination;
                    let expected = format!(
                        "{}:{}\0",
                        destination.host().to_ascii_lowercase(),
                        destination.port()
                    );
                    assert_eq!(data, expected.as_bytes());
                    (4, &[][..])
                }
                2 => (2, data),
                _ => return Err(StreamError::Protocol),
            };
            self.expected = reply;
            self.pending = Some(self.relay.1.encode(self.circuit, 3, reply, data));
            Ok(Poll::Ready(()))
        }
        fn poll_receive(
            &mut self,
            deadline: u64,
            out: &mut [u8; RELAY_BODY_LEN],
        ) -> Result<Poll<()>, StreamError> {
            assert!(!self.fenced);
            assert_eq!(deadline, self.admission.deadline);
            let Some(mut cell) = self.pending.take() else {
                return Ok(Poll::Pending);
            };
            self.client
                .1
                .decode(self.circuit, 3, self.expected, &mut cell)
                .map_err(|_| StreamError::Protocol)?;
            out.copy_from_slice(&cell[5..]);
            Ok(Poll::Ready(()))
        }
        fn fence(&mut self) {
            assert!(!self.fenced);
            self.fenced = true;
        }
        fn poll_drain(&mut self) -> Result<Poll<()>, StreamError> {
            assert!(self.fenced);
            if self.closed.get() {
                self.pending = None;
                Ok(Poll::Ready(()))
            } else {
                Ok(Poll::Pending)
            }
        }
    }

    #[test]
    fn portable_outbound_exchange_owns_backpressure_and_retirement() {
        let request = Connect {
            destination: Destination::new("Relay.Example", NonZeroU16::new(9418).unwrap()).unwrap(),
            isolation: Isolation(NonZeroU64::new(93).unwrap()),
            deadline: 10,
        };
        let time = Cell::new(0);
        let blocked = Cell::new(true);
        let closed = Cell::new(false);
        let owner = || EchoCircuit::new(request, 33, &time, &blocked, &closed);
        let mut first = OutboundStream::new(owner(), request);
        assert_eq!(first.poll_open(), Ok(Poll::Pending));
        assert_eq!(first.poll_write(b"too early"), Err(StreamError::NotOpen));
        blocked.set(false);
        assert_eq!(first.poll_open(), Ok(Poll::Pending));
        assert_eq!(first.poll_open(), Ok(Poll::Ready(())));

        blocked.set(true);
        assert_eq!(first.poll_write(b"not consumed"), Ok(Poll::Pending));
        blocked.set(false);
        let sent = b"independent byte-stream consumer";
        assert_eq!(first.poll_write(sent), Ok(Poll::Ready(sent.len())));
        let mut received = [0; 64];
        assert_eq!(first.poll_read(&mut received[..2]), Ok(Poll::Ready(2)));
        assert_eq!(
            first.poll_read(&mut received[2..]),
            Ok(Poll::Ready(sent.len() - 2))
        );
        assert_eq!(&received[..sent.len()], sent);
        first.cancel();
        assert_eq!(first.poll_read(&mut received), Err(StreamError::Cancelled));
        assert_eq!(first.poll_retire(), Ok(Poll::Pending));
        time.set(request.deadline);
        closed.set(true);
        assert_eq!(first.poll_retire(), Ok(Poll::Ready(())));

        time.set(0);
        let wrong = Connect {
            isolation: Isolation(NonZeroU64::MIN),
            ..request
        };
        let mut mismatched = OutboundStream::new(owner(), wrong);
        assert_eq!(mismatched.poll_open(), Err(StreamError::Unauthorized));
        let mut expired = OutboundStream::new(owner(), request);
        assert_eq!(expired.poll_open(), Ok(Poll::Pending));
        time.set(request.deadline);
        assert_eq!(expired.poll_open(), Err(StreamError::Deadline));
    }

    #[test]
    fn consumer_allocations_keep_scope_and_retirement_independent() {
        let port = NonZeroU16::new(443).unwrap();
        let first_request = Connect {
            destination: Destination::new("first.example", port).unwrap(),
            isolation: Isolation(NonZeroU64::MIN),
            deadline: 10,
        };
        let second_request = Connect {
            destination: Destination::new("second.example", port).unwrap(),
            isolation: Isolation(NonZeroU64::new(2).unwrap()),
            ..first_request
        };
        let first_slot = ConsumerSlot::new(first_request.destination, first_request.isolation);
        let second_slot = ConsumerSlot::new(second_request.destination, second_request.isolation);
        let time = Cell::new(0);
        let pending_send = Cell::new(false);
        let first_drained = Cell::new(false);
        let second_drained = Cell::new(false);
        let successor_drained = Cell::new(false);
        let unexpected_allocation =
            |_| -> Result<EchoCircuit<'_>, StreamError> { panic!("owner must not allocate") };
        let wrong_destination = Connect {
            destination: second_request.destination,
            ..first_request
        };
        assert!(matches!(
            first_slot.connect(wrong_destination, unexpected_allocation),
            Err(StreamError::Unauthorized)
        ));
        let wrong_partition = Connect {
            isolation: second_request.isolation,
            ..first_request
        };
        assert!(matches!(
            first_slot.connect(wrong_partition, unexpected_allocation),
            Err(StreamError::Unauthorized)
        ));
        assert!(matches!(
            first_slot.connect(first_request, |_| Err::<EchoCircuit<'_>, _>(
                StreamError::Unavailable
            )),
            Err(StreamError::Unavailable)
        ));

        let mut first = first_slot
            .connect(first_request, |request| {
                Ok(EchoCircuit::new(
                    request,
                    11,
                    &time,
                    &pending_send,
                    &first_drained,
                ))
            })
            .unwrap();
        let mut second = second_slot
            .connect(second_request, |request| {
                Ok(EchoCircuit::new(
                    request,
                    12,
                    &time,
                    &pending_send,
                    &second_drained,
                ))
            })
            .unwrap();
        assert_eq!(first.poll_open(), Ok(Poll::Pending));
        assert_eq!(second.poll_open(), Ok(Poll::Pending));
        assert_eq!(first.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(second.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(first.poll_write(b"first"), Ok(Poll::Ready(5)));
        assert_eq!(second.poll_write(b"second"), Ok(Poll::Ready(6)));
        first.cancel();
        assert_eq!(first.poll_retire(), Ok(Poll::Pending));
        assert!(matches!(
            first_slot.connect(first_request, unexpected_allocation),
            Err(StreamError::Unavailable)
        ));
        let mut output = [0; 6];
        assert_eq!(first.poll_read(&mut output), Err(StreamError::Cancelled));
        assert_eq!(output, [0; 6]);
        assert_eq!(second.poll_read(&mut output), Ok(Poll::Ready(6)));
        assert_eq!(&output, b"second");

        first_drained.set(true);
        assert_eq!(first.poll_retire(), Ok(Poll::Ready(())));
        let mut successor = first_slot
            .connect(first_request, |request| {
                Ok(EchoCircuit::new(
                    request,
                    13,
                    &time,
                    &pending_send,
                    &successor_drained,
                ))
            })
            .unwrap();
        assert_eq!(first.poll_retire(), Ok(Poll::Ready(())));
        assert!(matches!(
            first_slot.connect(first_request, unexpected_allocation),
            Err(StreamError::Unavailable)
        ));
        assert_eq!(successor.poll_open(), Ok(Poll::Pending));
        assert_eq!(successor.poll_open(), Ok(Poll::Ready(())));
        drop(successor);
        assert!(matches!(
            first_slot.connect(first_request, unexpected_allocation),
            Err(StreamError::Unavailable)
        ));

        second.cancel();
        assert_eq!(second.poll_retire(), Ok(Poll::Pending));
        assert!(matches!(
            second_slot.connect(second_request, unexpected_allocation),
            Err(StreamError::Unavailable)
        ));
        second_drained.set(true);
        assert_eq!(second.poll_retire(), Ok(Poll::Ready(())));
    }
}
pub(super) fn open_circuit<'a>(
    stream: &'a mut TlsClientStream,
    id: u32,
    keys: &[u8; 92],
    onion: [u8; 32],
    port: u16,
    exit: Exit,
    signals: &'a Signals,
) -> CircuitIo<'a> {
    let (mut forward, mut backward) = directions(keys);
    stream.write_all(&forward.encode(id, 3, 10, &[])).unwrap();
    let mut reply = read_frame(|b| stream.read(b).unwrap());
    assert!(backward.decode(id, 3, 10, &mut reply).unwrap().is_empty());
    let (secret, data) = extension(id, onion, port, SECOND_ID);
    stream.write_all(&forward.encode(id, 9, 14, &data)).unwrap();
    let mut reply = read_frame(|b| stream.read(b).unwrap());
    let extended = backward.decode(id, 3, 15, &mut reply).unwrap();
    let keys2 = finish_extension(id, onion, secret, SECOND_ID, extended);
    let (mut middle_f, mut middle_b) = directions(&keys2.0);
    let (secret, data) = extension(id, exit.onion, exit.port, EXIT_ID);
    let mut request = middle_f.encode(id, 9, 14, &data);
    forward.crypt(&mut request[5..]);
    stream.write_all(&request).unwrap();
    let mut reply = read_frame(|b| stream.read(b).unwrap());
    backward.crypt(&mut reply[5..]);
    let extended = middle_b.decode(id, 3, 15, &mut reply).unwrap();
    let keys3 = finish_extension(id, exit.onion, secret, EXIT_ID, extended);
    let (inner_f, inner_b) = directions(&keys3.0);
    CircuitIo {
        stream,
        id,
        forward: [forward, middle_f, inner_f],
        backward: [backward, middle_b, inner_b],
        signals,
    }
}

pub(super) fn client(
    mut io: CircuitIo<'_>,
    outcome: Outcome,
    selected: &mut Option<PayloadRecord>,
) {
    io.send(1, DEST).unwrap();
    assert_eq!(io.receive(4, 8).unwrap(), [127, 0, 0, 1, 0, 0, 0, 0]);
    if matches!(outcome, Outcome::WrongName) {
        let root = std::fs::read(std::env::var_os("MRML_LOOPBACK_CA_DER").unwrap()).unwrap();
        let now = mrml_runtime::unix_time_seconds().unwrap();
        let leaf = std::fs::read(loopback_fixture().join("b.der")).unwrap();
        let parsed = mrml_tls::Certificate::parse(&leaf).unwrap();
        parsed.verify_hostname("localhost").unwrap();
        assert!(parsed.verify_hostname("mrml.ca").is_err());
        mrml_tls::verify_server_chain_at(&[&leaf, &root], &[&root], now, 8).unwrap();
        assert!(matches!(
            mrml_tls::metadata_tls(&mut io, &[&root], now),
            Err(mrml_tls::TlsError::Certificate)
        ));
    } else if outcome.payload() {
        let record = selected
            .as_ref()
            .expect("signed record required before payload request");
        let root = std::fs::read(metadata_fixture().join("root.der")).unwrap();
        let mut tls = mrml_tls::fixture_payload_tls(&mut io, &[&root], 1830297600).unwrap();
        let mut received = [0; 512];
        let n = tls.read(&mut received).unwrap();
        let bytes = http_body(&received[..n]);
        assert_eq!(record.matches(bytes), matches!(outcome, Outcome::Payload));
    } else {
        let root = std::fs::read(metadata_fixture().join("root.der")).unwrap();
        let mut tls = mrml_tls::metadata_tls(&mut io, &[&root], 1830297600).unwrap();
        let mut response = [0; 512];
        let n = tls.read(&mut response).unwrap();
        *selected = check_response(outcome, &response[..n]);
    }
    io.send(3, &[6]).unwrap();
    assert_eq!(io.receive(3, 1).unwrap(), [6]);
    io.signal(Step::Stop);
}
#[derive(Clone, Copy)]
pub(super) struct Exit {
    pub(super) onion: [u8; 32],
    port: u16,
}
const EXIT_ID: [u8; 20] = [0x44; 20];
fn extension(id: u32, onion: [u8; 32], port: u16, node: [u8; 20]) -> ([u8; 32], Vec<u8>) {
    let secret = ntor::fresh_scalar();
    let mut req = ntor::create(id, onion, secret);
    req[9..29].copy_from_slice(&node);
    let mut data = vec![2, 0, 6, 127, 0, 0, 1, 0x23, 0x29, 2, 20];
    data[7..9].copy_from_slice(&port.to_be_bytes());
    data.extend(node);
    data.extend(&req[5..93]);
    (secret, data)
}
fn finish_extension(
    id: u32,
    onion: [u8; 32],
    secret: [u8; 32],
    node: [u8; 20],
    extended: &[u8],
) -> ntor::HopKeys {
    assert_eq!(extended.len(), 66);
    let mut created = [0; FIXED_CELL];
    created[..4].copy_from_slice(&id.to_be_bytes());
    created[4] = 11;
    created[5..71].copy_from_slice(extended);
    assert!(ntor::verify_node(id, onion, secret, &created, &[0xff; 20]).is_err());

    ntor::HopKeys::expand(ntor::verify_node(id, onion, secret, &created, &node).unwrap())
}
const SECOND_ID: [u8; 20] = [0x42; 20];
const DEST: &[u8] = b"mrml.ca:443\0";
pub(super) const BYTE_DEST_HOST: &str = "bytes.example";
pub(super) const BYTE_DEST_PORT: u16 = 9418;
const BYTE_DEST: &[u8] = b"bytes.example:9418\0";
const REQUEST: &[u8] =
    b"GET /updates/metadata HTTP/1.1\r\nHost: mrml.ca\r\nConnection: close\r\n\r\n";
// Reviewed offline statement and artifact readers, used with fixture-only signing keys.
#[path = "artifact_record.rs"]
mod artifact_record;
#[path = "update_statement.rs"]
mod update_statement;
pub(super) use update_statement::PayloadRecord;
const PAYLOAD: &[u8] = b"disposable payload";
const RETRY:&[u8] = b"HTTP/1.1 503 Retry\r\nSet-Cookie: id=fixture\r\nETag: \"personalized\"\r\nContent-Length: 0\r\n\r\n";
fn response(outcome: Outcome) -> Vec<u8> {
    if matches!(outcome, Outcome::Retryable) {
        return RETRY.to_vec();
    }
    let body = match outcome {
        Outcome::Payload => PAYLOAD.to_vec(),
        Outcome::ChangedPayload => {
            let mut b = PAYLOAD.to_vec();
            b[0] ^= 1;
            b
        }
        Outcome::Success => update_statement::signed_body(),
        _ => unreachable!(),
    };
    let mut http =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    http.extend(body);
    http
}
fn check_response(outcome: Outcome, received: &[u8]) -> Option<PayloadRecord> {
    if matches!(outcome, Outcome::Retryable) {
        assert_eq!(received, RETRY);
        return None;
    }
    Some(update_statement::check(http_body(received)))
}
fn http_body(received: &[u8]) -> &[u8] {
    let bytes = received
        .strip_prefix(b"HTTP/1.1 200 OK\r\nContent-Length: ")
        .unwrap();
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body = &bytes[end + 4..];
    assert_eq!(&bytes[..end], body.len().to_string().as_bytes());
    body
}

const OUTBOUND: u32 = 0x80000401;

pub(super) fn relay_answer(
    node: [u8; 20],
    handshake: &[u8],
    onion_secret: [u8; 32],
) -> (Vec<u8>, ntor::HopKeys) {
    use mrml_crypto::{hmac_sha256, x25519_public, x25519_shared};
    let onion = x25519_public(onion_secret);
    assert!(
        handshake.len() == 88
            && handshake[..4] == [0, 2, 0, 84]
            && handshake[4..24] == node
            && handshake[24..56] == onion
    );
    let x = handshake[56..88].try_into().unwrap();
    let ephemeral = ntor::fresh_scalar();
    let y = x25519_public(ephemeral);
    let xy = x25519_shared(ephemeral, x).unwrap();
    let xb = x25519_shared(onion_secret, x).unwrap();
    let p = b"ntor-curve25519-sha256-1";
    let verify = hmac_sha256(
        b"ntor-curve25519-sha256-1:verify",
        &[&xy, &xb, &node, &onion, &x, &y, p],
    );
    let tag = hmac_sha256(
        b"ntor-curve25519-sha256-1:mac",
        &[&verify, &node, &onion, &y, &x, p, b"Server"],
    );
    let mut reply = vec![0, 64];
    reply.extend(y);
    reply.extend(tag);
    (
        reply,
        ntor::HopKeys::expand(hmac_sha256(
            b"ntor-curve25519-sha256-1:key_extract",
            &[&xy, &xb, &node, &onion, &x, &y, p],
        )),
    )
}
pub(super) fn server(
    stream: &mut TlsServerStream,
    id: u32,
    keys: &[u8; 92],
    port: u16,
    pin: [u8; 32],
    steps: Steps,
) {
    let (mut forward, mut backward) = directions(keys);
    let mut request = read_frame(|b| stream.read(b).unwrap());
    assert!(forward.decode(id, 3, 10, &mut request).unwrap().is_empty());
    stream.write_all(&backward.encode(id, 3, 10, &[])).unwrap();
    let mut request = read_frame(|b| stream.read(b).unwrap());
    let extension = forward.decode(id, 9, 14, &mut request).unwrap();
    assert!(
        extension.len() == 119
            && extension[..7] == [2, 0, 6, 127, 0, 0, 1]
            && extension[7..9] == port.to_be_bytes()
            && extension[9..11] == [2, 20]
            && extension[11..31] == SECOND_ID
    );
    let connect = || TlsClientStream::connect_resolved("localhost", [127, 0, 0, 1], port).unwrap();
    let prior = super::super::auth0003::prior_binding(&connect());
    let mut mismatch = connect();
    auth0003::initiate(Link::FirstToMiddle, &mut mismatch, Some(prior));
    drop(mismatch);
    let mut next = TlsClientStream::connect_resolved("localhost", [127, 0, 0, 1], port).unwrap();
    assert_eq!(next.verified_peer_leaf_sha256(), Some(&pin));
    auth0003::initiate(Link::FirstToMiddle, &mut next, None);
    assert_ne!(id, OUTBOUND);
    let mut create = [0; FIXED_CELL];
    create[..4].copy_from_slice(&OUTBOUND.to_be_bytes());
    create[4] = 10;
    create[5..93].copy_from_slice(&extension[31..]);
    next.write_all(&create).unwrap();
    let created = read_frame(|b| next.read(b).unwrap());
    assert_eq!(created[..4], OUTBOUND.to_be_bytes());
    assert_eq!(created[4..7], [11, 0, 64]);
    let response = &created[5..71];
    stream
        .write_all(&backward.encode(id, 3, 15, response))
        .unwrap();
    {
        let mut cell = read_frame(|b| stream.read(b).unwrap());
        assert!(cell[..4] == id.to_be_bytes() && cell[4] == 9);
        forward.crypt(&mut cell[5..]);
        cell[..4].copy_from_slice(&OUTBOUND.to_be_bytes());
        next.write_all(&cell).unwrap();
        let mut cell = read_frame(|b| next.read(b).unwrap());
        assert!(cell[..4] == OUTBOUND.to_be_bytes() && cell[4] == 3);
        backward.crypt(&mut cell[5..]);
        cell[..4].copy_from_slice(&id.to_be_bytes());
        stream.write_all(&cell).unwrap();
    }
    loop {
        let step = next_step(&steps);
        if matches!(step, Step::Stop) {
            break;
        }
        forward_step(
            step,
            stream,
            id,
            &mut next,
            OUTBOUND,
            &mut forward,
            &mut backward,
        );
    }
}

// The only permitted exit maps this synthetic destination to an ephemeral loopback listener.
pub(super) struct FixtureRelay {
    pub(super) port: u16,
    pub(super) pin: [u8; 32],
    pub(super) onion: [u8; 32],
    pub(super) exit: Exit,
    pub(super) worker: std::thread::JoinHandle<()>,
}

pub(super) fn spawn_second(steps: Steps, exit_steps: Steps, outcome: Outcome) -> FixtureRelay {
    spawn_second_with_peer(steps, exit_steps, outcome, None)
}

pub(super) fn spawn_second_with_peer(
    steps: Steps,
    exit_steps: Steps,
    outcome: Outcome,
    peer: Option<Arc<DuplexPeer>>,
) -> FixtureRelay {
    let (exit, exit_pin, exit_worker) = spawn_exit(exit_steps, outcome, peer);
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let config = super::TlsServerConfig::from_pem(
        &std::fs::read(dir.join("a-chain.pem")).unwrap(),
        &std::fs::read(dir.join("a.key")).unwrap(),
    )
    .unwrap();
    let pin = mrml_crypto::Sha256::digest(&std::fs::read(dir.join("a.der")).unwrap());
    let listener = mrml_runtime::TcpListener::bind(super::LOOPBACK, 0).unwrap();
    let port = listener.local_port().unwrap();
    let secret = ntor::fresh_scalar();
    let onion = mrml_crypto::x25519_public(secret);
    let worker = std::thread::spawn(move || {
        drop(TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap());
        let mut mismatch = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        assert!(!auth0003::accept(Link::FirstToMiddle, &mut mismatch, pin));
        drop(mismatch);
        let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        assert!(auth0003::accept(Link::FirstToMiddle, &mut tls, pin));
        let create = read_frame(|b| tls.read(b).unwrap());
        assert!(create[..4] == OUTBOUND.to_be_bytes() && create[4] == 10);
        let (reply, keys) = relay_answer(SECOND_ID, &create[5..93], secret);
        let mut frame = [0; FIXED_CELL];
        frame[..4].copy_from_slice(&OUTBOUND.to_be_bytes());
        frame[4] = 11;
        frame[5..71].copy_from_slice(&reply);
        tls.write_all(&frame).unwrap();
        let (mut forward, mut backward) = directions(&keys.0);
        let mut req = read_frame(|b| tls.read(b).unwrap());
        let payload = forward.decode(OUTBOUND, 9, 14, &mut req).unwrap();
        assert!(
            payload.len() == 119
                && payload[..7] == [2, 0, 6, 127, 0, 0, 1]
                && payload[7..9] == exit.port.to_be_bytes()
                && payload[9..11] == [2, 20]
                && payload[11..31] == EXIT_ID
        );
        let mut peer =
            TlsClientStream::connect_resolved("localhost", super::LOOPBACK, exit.port).unwrap();
        assert_eq!(peer.verified_peer_leaf_sha256(), Some(&exit_pin));
        auth0003::initiate(Link::MiddleToExit, &mut peer, None);
        let mut create = [0; FIXED_CELL];
        create[..4].copy_from_slice(&EXIT_CIRCUIT.to_be_bytes());
        create[4] = 10;
        create[5..93].copy_from_slice(&payload[31..]);
        peer.write_all(&create).unwrap();
        let reply = read_frame(|b| peer.read(b).unwrap());
        assert!(reply[..4] == EXIT_CIRCUIT.to_be_bytes() && reply[4..7] == [11, 0, 64]);
        tls.write_all(&backward.encode(OUTBOUND, 3, 15, &reply[5..71]))
            .unwrap();
        loop {
            let step = next_step(&steps);
            if matches!(step, Step::Stop) {
                break;
            }
            forward_step(
                step,
                &mut tls,
                OUTBOUND,
                &mut peer,
                EXIT_CIRCUIT,
                &mut forward,
                &mut backward,
            );
        }
        exit_worker.join().unwrap();
    });
    FixtureRelay {
        port,
        pin,
        onion,
        exit,
        worker,
    }
}

#[test]
fn refuses_changed_ciphertext_and_wrong_direction() {
    let keys = ntor::HopKeys::expand(std::array::from_fn(|i| i as u8));
    let (mut send, _) = directions(&keys.0);
    let message = send.encode(0x80000001, 3, 10, &[]);
    let (mut receiver, mut backward) = directions(&keys.0);
    let mut altered = message;
    altered[100] ^= 1;
    assert!(receiver.decode(0x80000001, 3, 10, &mut altered).is_err());
    let mut misplaced = message;
    assert!(receiver.decode(0x80000002, 3, 10, &mut misplaced).is_err());
    let mut swapped = message;
    assert!(backward.decode(0x80000001, 3, 10, &mut swapped).is_err());
}

#[test]
#[ignore = "requires the disposable localhost TLS fixture"]
fn auth0003_exporter_sessions() {
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let config = super::TlsServerConfig::from_pem(
        &std::fs::read(dir.join("a-chain.pem")).unwrap(),
        &std::fs::read(dir.join("a.key")).unwrap(),
    )
    .unwrap();
    let listener = mrml_runtime::TcpListener::bind(super::LOOPBACK, 0).unwrap();
    let port = listener.local_port().unwrap();
    let server = std::thread::spawn(move || {
        let mut results = Vec::new();
        for _ in 0..2 {
            let stream = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
            results.push(stream.tor_auth0003_binding(&[3; 32]).unwrap());
        }
        results
    });
    let mut results = Vec::new();
    for _ in 0..2 {
        let stream = TlsClientStream::connect_resolved("localhost", super::LOOPBACK, port).unwrap();
        let binding = stream.tor_auth0003_binding(&[3; 32]).unwrap();
        assert!(binding != stream.tor_auth0003_binding(&[4; 32]).unwrap());
        results.push(binding);
    }
    assert!(results == server.join().unwrap());
    assert!(results[0] != results[1]);
}

const EXIT_CIRCUIT: u32 = 0x80000402;
fn spawn_exit(
    steps: Steps,
    outcome: Outcome,
    peer: Option<Arc<DuplexPeer>>,
) -> (Exit, [u8; 32], std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let config = super::TlsServerConfig::from_pem(
        &std::fs::read(dir.join("b-chain.pem")).unwrap(),
        &std::fs::read(dir.join("b.key")).unwrap(),
    )
    .unwrap();
    let pin = mrml_crypto::Sha256::digest(&std::fs::read(dir.join("b.der")).unwrap());
    let listener = mrml_runtime::TcpListener::bind(super::LOOPBACK, 0).unwrap();
    let port = listener.local_port().unwrap();
    let secret = ntor::fresh_scalar();
    let onion = mrml_crypto::x25519_public(secret);
    let worker = std::thread::spawn(move || {
        let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        assert!(auth0003::accept(Link::MiddleToExit, &mut tls, pin));
        let create = read_frame(|b| tls.read(b).unwrap());
        assert!(create[..4] == EXIT_CIRCUIT.to_be_bytes() && create[4] == 10);
        let (reply, keys) = relay_answer(EXIT_ID, &create[5..93], secret);
        let mut frame = [0; FIXED_CELL];
        frame[..4].copy_from_slice(&EXIT_CIRCUIT.to_be_bytes());
        frame[4] = 11;
        frame[5..71].copy_from_slice(&reply);
        tls.write_all(&frame).unwrap();
        let (mut forward, mut backward) = directions(&keys.0);
        if let Some(peer) = peer {
            duplex_exit(&steps, &mut tls, &mut forward, &mut backward, &peer);
            return;
        }
        if matches!(outcome, Outcome::Bytes) {
            byte_exit(&steps, &mut tls, &mut forward, &mut backward);
            return;
        }
        assert!(matches!(next_step(&steps), Step::Send));
        let mut begin = read_frame(|b| tls.read(b).unwrap());
        assert_eq!(
            forward.decode(EXIT_CIRCUIT, 3, 1, &mut begin).unwrap(),
            DEST
        );
        let listener = mrml_runtime::TcpListener::bind(super::LOOPBACK, 0).unwrap();
        let port = listener.local_port().unwrap();
        let endpoint = std::thread::spawn(move || {
            let (dir, chain, key) = if matches!(outcome, Outcome::WrongName) {
                (loopback_fixture(), "b-chain.pem", "b.key")
            } else {
                (metadata_fixture(), "chain.pem", "public-test-only.key")
            };
            let config = super::TlsServerConfig::from_pem(
                &std::fs::read(dir.join(chain)).unwrap(),
                &std::fs::read(dir.join(key)).unwrap(),
            )
            .unwrap()
            .require_server_name("mrml.ca")
            .unwrap();
            let handshake = TlsServerStream::accept(listener.accept().unwrap(), &config);
            if matches!(outcome, Outcome::WrongName) {
                assert!(handshake.is_err());
                return;
            }
            let mut app = handshake.unwrap();
            let mut bytes = [0; 256];
            let n = app.read(&mut bytes).unwrap();
            let expected: &[u8] = if outcome.payload() {
                b"GET /updates/fixtures/org.mrml.zstd/3 HTTP/1.1\r\nHost: mrml.ca\r\nConnection: close\r\n\r\n"
            } else {
                REQUEST
            };
            assert_eq!(&bytes[..n], expected);
            app.write_all(&response(outcome)).unwrap();
        });
        let mut exit = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        exit.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        exit.set_write_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        assert!(matches!(next_step(&steps), Step::Receive(8)));
        tls.write_all(&backward.encode(EXIT_CIRCUIT, 3, 4, &[127, 0, 0, 1, 0, 0, 0, 0]))
            .unwrap();
        let mut ended = false;
        loop {
            match next_step(&steps) {
                Step::Send => {
                    let mut f = read_frame(|b| tls.read(b).unwrap());
                    let mut trial = f;
                    // Determine the relay command without advancing the running state twice.
                    let mut view = Direction {
                        key: forward.key,
                        position: forward.position,
                        digest: forward.digest.clone(),
                    };
                    view.crypt(&mut trial[5..]);
                    match trial[5] {
                        2 if !ended => exit
                            .write_all(forward.decode(EXIT_CIRCUIT, 3, 2, &mut f).unwrap())
                            .unwrap(),
                        3 if !ended => {
                            assert_eq!(forward.decode(EXIT_CIRCUIT, 3, 3, &mut f).unwrap(), &[6]);
                            exit.shutdown(std::net::Shutdown::Both).unwrap();
                            ended = true;
                        }
                        _ => panic!("unexpected fixture relay command"),
                    }
                }
                Step::Receive(size) if !ended => {
                    assert!((1..=498).contains(&size));
                    let mut data = [0; 498];
                    exit.read_exact(&mut data[..size]).unwrap();
                    tls.write_all(&backward.encode(EXIT_CIRCUIT, 3, 2, &data[..size]))
                        .unwrap();
                }
                Step::Receive(1) if ended => tls
                    .write_all(&backward.encode(EXIT_CIRCUIT, 3, 3, &[6]))
                    .unwrap(),
                Step::Stop if ended => break,
                _ => panic!("unexpected fixture exit state"),
            }
        }
        endpoint.join().unwrap();
    });
    (Exit { onion, port }, pin, worker)
}

// The localhost exit is itself the disposable byte endpoint. It recognizes
// only the fixture's synthetic destination and never opens a destination socket.
fn open_byte_stream(
    steps: &Steps,
    tls: &mut TlsServerStream,
    forward: &mut Direction,
    backward: &mut Direction,
) -> Option<u16> {
    match next_step(steps) {
        Step::Send => (),
        Step::Stop => return None,
        _ => panic!("unexpected fixture byte stream opening"),
    }
    let mut cell = read_frame(|out| tls.read(out).unwrap());
    let begin = forward
        .decode_message(EXIT_CIRCUIT, 3, None, &mut cell)
        .unwrap();
    assert_eq!(begin.command, 1);
    assert_eq!(begin.data, BYTE_DEST);
    assert_ne!(begin.stream, 0);
    let stream = begin.stream;
    assert!(matches!(next_step(steps), Step::Receive(_)));
    tls.write_all(&backward.encode_message(
        EXIT_CIRCUIT,
        3,
        RelayMessage {
            command: 4,
            stream,
            data: &[],
        },
    ))
    .unwrap();
    Some(stream)
}

fn byte_exit(
    steps: &Steps,
    tls: &mut TlsServerStream,
    forward: &mut Direction,
    backward: &mut Direction,
) {
    let Some(stream) = open_byte_stream(steps, tls, forward, backward) else {
        return;
    };
    loop {
        assert!(matches!(next_step(steps), Step::Send));
        let mut cell = read_frame(|out| tls.read(out).unwrap());
        let message = forward
            .decode_message(EXIT_CIRCUIT, 3, None, &mut cell)
            .unwrap();
        assert_eq!(message.stream, stream);
        let ended = match message.command {
            2 => false,
            3 => {
                assert_eq!(message.data, &[1]);
                true
            }
            _ => panic!("unexpected fixture byte stream command"),
        };
        assert!(matches!(next_step(steps), Step::Receive(_)));
        tls.write_all(&backward.encode_message(EXIT_CIRCUIT, 3, message))
            .unwrap();
        if ended {
            assert!(matches!(next_step(steps), Step::Stop));
            return;
        }
    }
}

const PEER_CAPACITY: usize = 2 * MAX_RELAY_DATA;
const PEER_FRAGMENT: usize = 29;

#[derive(Default)]
struct PeerState {
    incoming: Vec<u8>,
    incoming_reserved: usize,
    outgoing: VecDeque<u8>,
    claimed: bool,
    ended: Option<u16>,
    acknowledge_end: bool,
}

/// A bounded application endpoint inside the disposable exit. The circuit
/// worker sees byte credit and readiness only. Application bytes cross the
/// authenticated relay cells in both directions.
#[derive(Default)]
pub(super) struct DuplexPeer {
    state: Mutex<PeerState>,
    end_permitted: Condvar,
}

impl DuplexPeer {
    pub(super) fn claim(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        !std::mem::replace(&mut state.claimed, true)
    }

    pub(super) fn reserve_incoming(&self, count: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.ended.is_some() || count > PEER_CAPACITY - state.incoming_reserved {
            return false;
        }
        state.incoming_reserved += count;
        true
    }

    pub(super) fn release_incoming(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        // The worker can retire at the deadline between reservation and enqueue.
        if state.ended.is_none() {
            state.incoming_reserved -= count;
        }
    }

    fn receive_from_circuit(&self, data: &[u8]) {
        let mut state = self.state.lock().unwrap();
        assert!(state.ended.is_none());
        assert!(state.incoming.len() + data.len() <= state.incoming_reserved);
        state.incoming.extend_from_slice(data);
    }

    pub(super) fn take_application_input(&self) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        let incoming = std::mem::take(&mut state.incoming);
        state.incoming_reserved -= incoming.len();
        incoming
    }

    pub(super) fn queue_application_output(&self, bytes: &[u8]) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.ended.is_some() || bytes.len() > PEER_CAPACITY - state.outgoing.len() {
            return false;
        }
        state.outgoing.extend(bytes);
        true
    }

    pub(super) fn has_application_output(&self) -> bool {
        !self.state.lock().unwrap().outgoing.is_empty()
    }

    fn take_output_fragment(&self) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        let count = state.outgoing.len().min(PEER_FRAGMENT);
        assert_ne!(count, 0);
        state.outgoing.drain(..count).collect()
    }

    fn end(&self, stream: u16) {
        let mut state = self.state.lock().unwrap();
        assert!(state.ended.replace(stream).is_none());
        state.outgoing.clear();
        state.incoming.clear();
        state.incoming_reserved = 0;
    }

    pub(super) fn ended_stream(&self) -> Option<u16> {
        self.state.lock().unwrap().ended
    }

    pub(super) fn allow_end(&self) {
        self.state.lock().unwrap().acknowledge_end = true;
        self.end_permitted.notify_one();
    }

    pub(super) fn wait_until_end_allowed(&self, deadline: Instant) -> bool {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .end_permitted
            .wait_timeout_while(
                state,
                deadline.saturating_duration_since(Instant::now()),
                |state| !state.acknowledge_end,
            )
            .unwrap();
        state.acknowledge_end && Instant::now() < deadline
    }
}

fn duplex_exit(
    steps: &Steps,
    tls: &mut TlsServerStream,
    forward: &mut Direction,
    backward: &mut Direction,
    peer: &DuplexPeer,
) {
    let Some(stream) = open_byte_stream(steps, tls, forward, backward) else {
        return;
    };
    let mut ended = false;
    loop {
        match next_step(steps) {
            Step::Send if !ended => {
                let mut cell = read_frame(|out| tls.read(out).unwrap());
                let message = forward
                    .decode_message(EXIT_CIRCUIT, 3, None, &mut cell)
                    .unwrap();
                assert_eq!(message.stream, stream);
                match message.command {
                    2 => peer.receive_from_circuit(message.data),
                    3 => {
                        assert_eq!(message.data, &[1]);
                        peer.end(stream);
                        ended = true;
                    }
                    _ => panic!("unexpected fixture duplex command"),
                }
            }
            Step::Receive(_) => {
                let bytes = if ended {
                    vec![1]
                } else {
                    peer.take_output_fragment()
                };
                let message = RelayMessage {
                    command: if ended { 3 } else { 2 },
                    stream,
                    data: &bytes,
                };
                tls.write_all(&backward.encode_message(EXIT_CIRCUIT, 3, message))
                    .unwrap();
            }
            Step::Stop if ended => return,
            _ => panic!("unexpected fixture duplex state"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Step {
    Send,
    Receive(usize),
    Stop,
}
pub(super) type Steps = std::sync::mpsc::Receiver<Step>;
pub(super) type Signals = [std::sync::mpsc::Sender<Step>; 3];
pub(super) fn schedule() -> (Signals, [Steps; 3]) {
    let [(a, x), (b, y), (c, z)] = std::array::from_fn(|_| std::sync::mpsc::channel());
    ([a, b, c], [x, y, z])
}

// Test scheduler selects a blocking I/O direction. Only real relay cells
// carry TLS records, commands, certificates and application bytes.
fn next_step(steps: &Steps) -> Step {
    steps
        .recv_timeout(std::time::Duration::from_secs(15))
        .unwrap()
}

pub(super) struct CircuitIo<'a> {
    stream: &'a mut TlsClientStream,
    id: u32,
    forward: [Direction; 3],
    backward: [Direction; 3],
    signals: &'a Signals,
}
impl CircuitIo<'_> {
    pub(super) fn bound_hosted_io(&self) -> Result<(), Error> {
        self.stream
            .set_application_io_timeout_millis(1_000)
            .map_err(|_| Error::Cell)
    }
    fn signal(&self, step: Step) {
        for s in self.signals {
            s.send(step).unwrap();
        }
    }
    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<(), mrml_tls::TlsError> {
        self.signal(Step::Send);
        let mut f = self.forward[2].encode(self.id, 3, cmd, data);
        self.forward[1].crypt(&mut f[5..]);
        self.forward[0].crypt(&mut f[5..]);
        self.stream.write_all(&f)
    }
    pub(super) fn send_message(&mut self, message: RelayMessage<'_>) -> Result<(), Error> {
        self.signal(Step::Send);
        let mut cell = self.forward[2].encode_message(self.id, 3, message);
        self.forward[1].crypt(&mut cell[5..]);
        self.forward[0].crypt(&mut cell[5..]);
        self.stream.write_all(&cell).map_err(|_| Error::Cell)
    }

    pub(super) fn receive_message(&mut self) -> Result<[u8; RELAY_BODY_LEN], Error> {
        // The intermediate relays forward a complete cell, irrespective of
        // the eventual stream message size.
        self.signal(Step::Receive(0));
        let mut cell = [0; FIXED_CELL];
        let mut remaining = &mut cell[..];
        while !remaining.is_empty() {
            let n = self.stream.read(remaining).map_err(|_| Error::Cell)?;
            if n == 0 {
                return Err(Error::Cell);
            }
            remaining = &mut remaining[n..];
        }
        self.backward[0].crypt(&mut cell[5..]);
        self.backward[1].crypt(&mut cell[5..]);
        self.backward[2].decode_message(self.id, 3, None, &mut cell)?;
        Ok(cell[5..].try_into().unwrap())
    }

    pub(super) fn stop(&self) {
        self.signal(Step::Stop);
    }
    fn receive(&mut self, cmd: u8, size: usize) -> Result<Vec<u8>, mrml_tls::TlsError> {
        self.signal(Step::Receive(size));
        let mut f = read_frame(|b| self.stream.read(b).unwrap());
        self.backward[0].crypt(&mut f[5..]);
        self.backward[1].crypt(&mut f[5..]);
        self.backward[2]
            .decode(self.id, 3, cmd, &mut f)
            .map(|data| data.to_vec())
            .map_err(|_| mrml_tls::TlsError::InvalidRecord)
    }
}
impl mrml_tls::TlsRecordStream for &mut CircuitIo<'_> {
    fn write_all(&mut self, data: &[u8]) -> Result<(), mrml_tls::TlsError> {
        for chunk in data.chunks(498) {
            self.send(2, chunk)?;
        }
        Ok(())
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), mrml_tls::TlsError> {
        for chunk in out.chunks_mut(498) {
            let data = self.receive(2, chunk.len())?;
            if data.len() != chunk.len() {
                return Err(mrml_tls::TlsError::InvalidRecord);
            }
            chunk.copy_from_slice(&data);
        }
        Ok(())
    }
}

fn forward_step(
    step: Step,
    input: &mut TlsServerStream,
    input_id: u32,
    output: &mut TlsClientStream,
    output_id: u32,
    forward: &mut Direction,
    backward: &mut Direction,
) {
    match step {
        Step::Send => {
            let mut f = read_frame(|b| input.read(b).unwrap());
            assert!(f[..4] == input_id.to_be_bytes() && f[4] == 3);
            forward.crypt(&mut f[5..]);
            f[..4].copy_from_slice(&output_id.to_be_bytes());
            output.write_all(&f).unwrap();
        }
        Step::Receive(_) => {
            let mut f = read_frame(|b| output.read(b).unwrap());
            assert!(f[..4] == output_id.to_be_bytes() && f[4] == 3);
            backward.crypt(&mut f[5..]);
            f[..4].copy_from_slice(&input_id.to_be_bytes());
            input.write_all(&f).unwrap();
        }
        Step::Stop => unreachable!(),
    }
}
fn metadata_fixture() -> std::path::PathBuf {
    std::env::var_os("MRML_UPDATE_TLS_FIXTURE")
        .expect("disposable update TLS fixture")
        .into()
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Retryable,
    Success,
    WrongName,
    Payload,
    ChangedPayload,
    Bytes,
}
impl Outcome {
    fn payload(self) -> bool {
        matches!(self, Self::Payload | Self::ChangedPayload)
    }
}
pub(super) fn loopback_fixture() -> std::path::PathBuf {
    std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap().into()
}
