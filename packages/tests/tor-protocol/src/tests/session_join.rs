//! Disposable client link handshake (unpadded fixture transcript). The fixture owner holds selection,
//! verification time and the only TLS stream. Only the checked fixture channel retains it.
//! Production needs an authenticated directory selection, trusted time and
//! an admitted transport owned throughout link negotiation and authorization.
use super::*;
use mrml_tls::{TlsClientStream, TlsServerConfig, TlsServerStream};

use crate::tor_versions::{Negotiated, initial_offer};

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const FIXED_CELL: usize = 514;

// https://spec.torproject.org/tor-spec/negotiating-channels.html#netinfo-cells
pub(super) fn client_netinfo(peer: [u8; 4]) -> [u8; FIXED_CELL] {
    let mut cell = [0; FIXED_CELL];
    cell[4] = 8;
    cell[9..11].copy_from_slice(&[4, 4]);
    cell[11..15].copy_from_slice(&peer);
    cell
}

pub(super) fn validate_netinfo(cell: &[u8; FIXED_CELL]) -> Result<(), Error> {
    if cell[..5] != [0, 0, 0, 0, 8] {
        return Err(Error::Cell);
    }
    // No address or timestamp received from the peer becomes trusted input.
    fn skip_address(bytes: &[u8]) -> Result<&[u8], Error> {
        let len = usize::from(*bytes.get(1).ok_or(Error::Cell)?);
        bytes.get(2 + len..).ok_or(Error::Cell)
    }
    let (count, mut rest) = skip_address(&cell[9..])?.split_first().ok_or(Error::Cell)?;
    for _ in 0..*count {
        rest = skip_address(rest)?;
    }
    Ok(())
}

#[path = "hosted_stream_fixture.rs"]
mod hosted_stream;
#[path = "ntor_fixture.rs"]
mod ntor;
#[path = "relay_fixture.rs"]
mod relay;
mod checked {
    use super::*;
    struct PendingResponder {
        stream: TlsClientStream,
        selected_identity: [u8; 32],
        now: u64,
    }

    impl PendingResponder {
        fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), Error> {
            while !out.is_empty() {
                let n = self.stream.read(out).map_err(|_| Error::Cell)?;
                if n == 0 {
                    return Err(Error::Cell);
                }
                out = &mut out[n..];
            }
            Ok(())
        }

        fn check(mut self) -> Result<FixtureChannel, Error> {
            self.stream
                .write_all(&initial_offer())
                .map_err(|_| Error::Cell)?;
            let mut prefix = [0; 5];
            self.read_exact(&mut prefix)?;
            let len = usize::from(u16::from_be_bytes([prefix[3], prefix[4]]));
            if len > 64 {
                return Err(Error::Cell);
            }
            let mut offer = prefix.to_vec();
            offer.resize(5 + len, 0);
            self.read_exact(&mut offer[5..])?;
            Negotiated::from_initial(&offer).map_err(|_| Error::Cell)?;
            let mut header = [0; 7];
            self.read_exact(&mut header)?;
            if header[..5] != [0, 0, 0, 0, 129] {
                return Err(Error::Cell);
            }
            let mut cell = header.to_vec();
            cell.resize(
                7 + usize::from(u16::from_be_bytes([header[5], header[6]])),
                0,
            );
            self.read_exact(&mut cell[7..])?;
            let digest = self.stream.verified_peer_leaf_sha256().ok_or(Error::Leaf)?;
            if certified_leaf_digest(&cell, &self.selected_identity, self.now)? != *digest {
                return Err(Error::Leaf);
            }
            self.read_exact(&mut header)?;
            if header[..5] != [0, 0, 0, 0, 130] {
                return Err(Error::Cell);
            }
            let len = usize::from(u16::from_be_bytes([header[5], header[6]]));
            let mut challenge = vec![0; len];
            self.read_exact(&mut challenge)?;
            let methods = challenge.get(32..34).ok_or(Error::Cell)?;
            if 34 + 2 * usize::from(u16::from_be_bytes([methods[0], methods[1]])) > len {
                return Err(Error::Cell);
            }
            let mut netinfo = [0; FIXED_CELL];
            self.read_exact(&mut netinfo)?;
            validate_netinfo(&netinfo)?;
            self.stream
                .write_all(&client_netinfo(LOOPBACK))
                .map_err(|_| Error::Cell)?;
            Ok(FixtureChannel {
                stream: self.stream,
                owner: std::rc::Rc::new(()),
                last: 0,
                draining: None,
                slots: [None, None],
            })
        }
    }

    // Local reservations only. No wire circuit ID or handshake completion is implied.
    pub(super) struct FixtureChannel {
        stream: TlsClientStream,
        owner: std::rc::Rc<()>,
        last: u64,
        draining: Option<(u64, Option<std::thread::JoinHandle<()>>)>,
        slots: [Option<(u64, Option<ntor::HopKeys>)>; 2],
    }
    pub(super) struct Reservation {
        owner: std::rc::Weak<()>,
        pub(super) sequence: u64,
    }

    impl FixtureChannel {
        pub(super) fn reserve(&mut self) -> Option<Reservation> {
            if self.draining.is_some() {
                return None;
            }
            let slot = self.slots.iter_mut().find(|s| s.is_none())?;
            self.last = self.last.checked_add(1)?;
            *slot = Some((self.last, None));
            Some(Reservation {
                owner: std::rc::Rc::downgrade(&self.owner),
                sequence: self.last,
            })
        }

        pub(super) fn retire(&mut self, reservation: &Reservation) -> bool {
            if self
                .draining
                .as_ref()
                .is_some_and(|(id, _)| *id == reservation.sequence)
            {
                return false;
            }
            if !reservation
                .owner
                .ptr_eq(&std::rc::Rc::downgrade(&self.owner))
            {
                return false;
            }
            let Some(slot) = self.slots.iter_mut().find(|s| {
                s.as_ref()
                    .is_some_and(|(id, _)| *id == reservation.sequence)
            }) else {
                return false;
            };
            *slot = None;
            true
        }

        /// A successful END exchange is followed by exit and middle worker
        /// shutdown. Keep the slot fenced until the exact worker chain joins.
        pub(super) fn finish_retirement(&mut self, ticket: &Reservation) -> Result<bool, Error> {
            if !ticket.owner.ptr_eq(&std::rc::Rc::downgrade(&self.owner)) {
                return Err(Error::Cell);
            }
            let (sequence, worker) = self.draining.as_ref().ok_or(Error::Cell)?;
            if *sequence != ticket.sequence {
                return Err(Error::Cell);
            }
            if !worker.as_ref().ok_or(Error::Cell)?.is_finished() {
                return Ok(false);
            }
            let worker = self
                .draining
                .as_mut()
                .and_then(|(_, worker)| worker.take())
                .ok_or(Error::Cell)?;
            if worker.join().is_err() {
                // The fixture cannot attest to teardown. Preserve a terminal fence.
                return Err(Error::Cell);
            }
            self.draining = None;
            if !self.retire(ticket) {
                return Err(Error::Cell);
            }
            Ok(true)
        }

        pub(super) fn evidence(&self, ticket: &Reservation) -> Option<[u8; 32]> {
            if !ticket.owner.ptr_eq(&std::rc::Rc::downgrade(&self.owner)) {
                return None;
            }
            self.slots
                .iter()
                .flatten()
                .find(|(id, _)| *id == ticket.sequence)?
                .1
                .as_ref()
                .map(ntor::HopKeys::evidence)
        }
        pub(super) fn exercise_extension(
            &mut self,
            ticket: &Reservation,
            relay: relay::FixtureRelay,
            signals: &relay::Signals,
            outcome: relay::Outcome,
            selected: &mut Option<relay::PayloadRecord>,
        ) -> Result<(), Error> {
            let io = self.open_extension(ticket, relay, signals)?;
            relay::client(io, outcome, selected);
            Ok(())
        }
        pub(super) fn open_extension<'a>(
            &'a mut self,
            ticket: &Reservation,
            relay: relay::FixtureRelay,
            signals: &'a relay::Signals,
        ) -> Result<relay::CircuitIo<'a>, Error> {
            if self.draining.is_some() {
                return Err(Error::Cell);
            }
            if !ticket.owner.ptr_eq(&std::rc::Rc::downgrade(&self.owner)) {
                return Err(Error::Cell);
            }
            let (_, keys) = self
                .slots
                .iter_mut()
                .flatten()
                .find(|(id, _)| *id == ticket.sequence)
                .ok_or(Error::Cell)?;
            self.draining = Some((ticket.sequence, Some(relay.worker)));
            Ok(relay::open_circuit(
                &mut self.stream,
                0x80000000 | u32::try_from(ticket.sequence).unwrap(),
                keys.as_mut()
                    .and_then(ntor::HopKeys::take_relay_schedule)
                    .ok_or(Error::Cell)?,
                relay.onion,
                relay.port,
                relay.exit,
                signals,
            ))
        }
        pub(super) fn check_first_hop(
            &mut self,
            ticket: &Reservation,
            onion: [u8; 32],
            secret: [u8; 32],
        ) -> Result<(), Error> {
            if self.evidence(ticket).is_some() || !self.retire(ticket) {
                return Err(Error::Cell);
            }
            let seq = u32::try_from(ticket.sequence).map_err(|_| Error::Cell)?;
            if seq >= 1 << 31 {
                return Err(Error::Cell);
            }
            let id = seq | (1 << 31);
            self.stream
                .write_all(&ntor::create(id, onion, secret))
                .map_err(|_| Error::Cell)?;
            let mut frame = [0; FIXED_CELL];
            let mut rest = &mut frame[..];
            while !rest.is_empty() {
                let n = self.stream.read(rest).map_err(|_| Error::Cell)?;
                if n == 0 {
                    return Err(Error::Cell);
                }
                rest = &mut rest[n..];
            }
            let keys = ntor::HopKeys::expand(ntor::verify(id, onion, secret, &frame)?);
            let slot = self
                .slots
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(Error::Cell)?;
            *slot = Some((ticket.sequence, Some(keys)));
            Ok(())
        }
        pub(super) fn read_marker(&mut self) -> Result<u8, Error> {
            let mut marker = [0];
            match self.stream.read(&mut marker) {
                Ok(1) => Ok(marker[0]),
                _ => Err(Error::Cell),
            }
        }
    }

    pub(super) fn check(
        stream: TlsClientStream,
        selected_identity: [u8; 32],
        now: u64,
    ) -> Result<FixtureChannel, Error> {
        PendingResponder {
            stream,
            selected_identity,
            now,
        }
        .check()
    }
}

fn open_fixture_channel(
    peer: &str,
    selected_identity: [u8; 32],
    now: u64,
    certified_leaf: [u8; 32],
    early_netinfo: bool,
) -> Result<(checked::FixtureChannel, TlsServerStream), Error> {
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let config = TlsServerConfig::from_pem(
        &std::fs::read(dir.join(format!("{peer}-chain.pem"))).unwrap(),
        &std::fs::read(dir.join(format!("{peer}.key"))).unwrap(),
    )
    .unwrap();
    let second = cert(5, 3, certified_leaf, &SIGN, 2, &[]);
    let mut cell = initial_offer().to_vec();
    cell.extend(certs_frame(&first(3), &second));
    let mut netinfo = client_netinfo(LOOPBACK);
    netinfo[5..9].copy_from_slice(&7199u32.to_be_bytes());
    netinfo[15..22].copy_from_slice(&[1, 4, 4, 127, 0, 0, 1]);
    if early_netinfo {
        cell.extend(netinfo);
    }
    cell.extend([0, 0, 0, 0, 130, 0, 34]);
    cell.extend([0; 34]); // inert challenge, no authentication methods
    cell.extend(netinfo);
    cell.push(peer.as_bytes()[0]); // Fixture marker following CERTS on this one connection.
    let listener = mrml_runtime::TcpListener::bind([127, 0, 0, 1], 0).unwrap();
    let port = listener.local_port().unwrap();
    let server = std::thread::spawn(move || {
        let socket = listener.accept().unwrap();
        let mut peer = TlsServerStream::accept(socket, &config).unwrap();
        peer.write_all(&cell).unwrap();
        peer
    });
    let stream = TlsClientStream::connect_resolved("localhost", [127, 0, 0, 1], port).unwrap();
    let result = checked::check(stream, selected_identity, now);
    let mut responder = server.join().unwrap();
    result.and_then(|mut channel| {
        let mut transcript = [0; 9 + FIXED_CELL];
        let mut rest = &mut transcript[..];
        while !rest.is_empty() {
            let n = responder.read(rest).unwrap();
            assert_ne!(n, 0);
            rest = &mut rest[n..];
        }
        assert_eq!(&transcript[..9], &initial_offer());
        let reply = &transcript[9..];
        assert_eq!(
            &reply[..16],
            &[0, 0, 0, 0, 8, 0, 0, 0, 0, 4, 4, 127, 0, 0, 1, 0]
        );
        assert!(reply[16..].iter().all(|&b| b == 0));
        assert_eq!(channel.read_marker()?, peer.as_bytes()[0]);
        Ok((channel, responder))
    })
}

#[test]
#[ignore = "requires disposable localhost chains a and b and a process-local CA bundle"]
fn checks_certs_from_the_owned_tls_session() {
    let run = open_fixture_channel;
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let id = ed25519_public(&ID);
    let a = Sha256::digest(&std::fs::read(dir.join("a.der")).unwrap());
    let b = Sha256::digest(&std::fs::read(dir.join("b.der")).unwrap());
    assert_ne!(a, b);
    assert_eq!(run("a", id, 7199, a, true).err(), Some(Error::Cell));
    let (mut channel, _peer_a) = run("a", id, 7199, a, false).unwrap();
    let (mut other, _peer_b) = run("b", id, 7199, b, false).unwrap();
    let ticket = channel.reserve().unwrap();
    assert_eq!(
        other.check_first_hop(&ticket, ntor::ONION, [17; 32]),
        Err(Error::Cell)
    );
    let wire_id = 0x80000000 | u32::try_from(ticket.sequence).unwrap();
    let responder = std::thread::spawn(move || {
        let mut peer = _peer_a;
        let mut frame = [0; FIXED_CELL];
        let mut rest = &mut frame[..];
        while !rest.is_empty() {
            let n = peer.read(rest).unwrap();
            assert_ne!(n, 0);
            rest = &mut rest[n..];
        }
        assert_eq!(&frame[..4], &wire_id.to_be_bytes());
        assert_eq!(&frame[4..9], &[10, 0, 2, 0, 84]);
        assert_eq!(&frame[9..29], &ntor::NODE);
        assert_eq!(&frame[29..61], &ntor::ONION);
        assert_eq!(&frame[61..93], &ntor::CLIENT);
        peer.write_all(&ntor::known_reply(wire_id)).unwrap();
    });
    assert_eq!(
        channel.check_first_hop(&ticket, ntor::ONION, [17; 32]),
        Ok(())
    );
    responder.join().unwrap();
    assert!(channel.evidence(&ticket) == Some(ntor::HopKeys::expand(ntor::SEED).evidence()));
    assert!(other.evidence(&ticket).is_none());
    assert!(channel.retire(&ticket));
    let delivery = channel.reserve().unwrap();
    let unrelated = other.reserve().unwrap();
    assert_eq!(ticket.sequence, unrelated.sequence);
    assert!(!other.retire(&delivery));
    assert!(channel.retire(&delivery));
    let retry = channel.reserve().unwrap();
    assert_ne!(delivery.sequence, retry.sequence);
    assert!(!channel.retire(&delivery));
    let pending = channel.reserve().unwrap();
    assert!(channel.reserve().is_none());
    assert!(channel.retire(&retry));
    drop(channel);
    assert!(!other.retire(&pending));
    assert!(other.retire(&unrelated));
    ntor::exercise_fresh(&mut other, _peer_b);
    assert_eq!(run("b", id, 7199, a, false).err(), Some(Error::Leaf));
    assert_eq!(
        run("a", ed25519_public(&SIGN), 7199, a, false).err(),
        Some(Error::SignerExtension)
    );
    assert_eq!(run("a", id, 7200, a, false).err(), Some(Error::Expired));
}
