//! Classic ntor (type 2), disposable vectors only.
//! https://spec.torproject.org/tor-spec/create-created-cells.html
use super::{Error, FIXED_CELL};
use mrml_crypto::{hmac_sha256, x25519_public, x25519_shared};

const PROTOCOL: &[u8] = b"ntor-curve25519-sha256-1";
// Independent responder-side known answers: OpenSSL X25519 and Python stdlib HMAC.
// Synthetic x,b,y scalars repeat 0x11,0x21,0x31. NODEID is a fixture selector.
pub(super) const NODE: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
pub(super) const ONION: [u8; 32] = [
    125, 52, 164, 129, 95, 166, 185, 130, 83, 94, 96, 175, 59, 217, 180, 149, 86, 129, 96, 128,
    241, 100, 31, 248, 29, 43, 124, 138, 232, 38, 138, 68,
];
pub(super) const CLIENT: [u8; 32] = [
    123, 78, 144, 155, 190, 127, 254, 68, 196, 101, 162, 32, 3, 125, 96, 142, 227, 88, 151, 211,
    30, 249, 114, 240, 127, 116, 137, 44, 176, 247, 63, 19,
];
pub(super) const SERVER: [u8; 32] = [
    4, 245, 242, 145, 98, 195, 26, 141, 239, 161, 142, 110, 116, 34, 36, 238, 128, 111, 193, 113,
    138, 39, 139, 232, 89, 186, 86, 32, 64, 43, 143, 58,
];
pub(super) const AUTH: [u8; 32] = [
    180, 188, 140, 112, 45, 232, 30, 114, 211, 161, 119, 255, 89, 162, 95, 98, 162, 156, 28, 163,
    114, 183, 179, 173, 11, 69, 106, 189, 198, 27, 70, 210,
];
pub(super) const SEED: [u8; 32] = [
    247, 128, 64, 161, 232, 207, 217, 69, 172, 71, 161, 87, 216, 156, 144, 45, 117, 160, 198, 204,
    68, 125, 99, 96, 228, 237, 51, 219, 185, 123, 47, 66,
];

pub(super) fn create(id: u32, onion: [u8; 32], secret: [u8; 32]) -> [u8; FIXED_CELL] {
    let mut frame = [0; FIXED_CELL];
    frame[..4].copy_from_slice(&id.to_be_bytes());
    frame[4..9].copy_from_slice(&[10, 0, 2, 0, 84]);
    frame[9..29].copy_from_slice(&NODE);
    frame[29..61].copy_from_slice(&onion);
    frame[61..93].copy_from_slice(&x25519_public(secret));
    frame
}
pub(super) fn verify(
    id: u32,
    onion: [u8; 32],
    secret: [u8; 32],
    frame: &[u8; FIXED_CELL],
) -> Result<[u8; 32], Error> {
    verify_node(id, onion, secret, frame, &NODE)
}
pub(super) fn verify_node(
    id: u32,
    onion: [u8; 32],
    secret: [u8; 32],
    frame: &[u8; FIXED_CELL],
    node: &[u8; 20],
) -> Result<[u8; 32], Error> {
    if frame[..4] != id.to_be_bytes() || frame[4..7] != [11, 0, 64] {
        return Err(Error::Cell);
    }
    let y = frame[7..39].try_into().unwrap();
    let xy = x25519_shared(secret, y).ok_or(Error::Signature)?;
    let xb = x25519_shared(secret, onion).ok_or(Error::Signature)?;
    let x = x25519_public(secret);
    let input: &[&[u8]] = &[&xy, &xb, node, &onion, &x, &y, PROTOCOL];
    let verify = hmac_sha256(b"ntor-curve25519-sha256-1:verify", input);
    let tag = hmac_sha256(
        b"ntor-curve25519-sha256-1:mac",
        &[&verify, node, &onion, &y, &x, PROTOCOL, b"Server"],
    );
    if tag
        .iter()
        .zip(&frame[39..71])
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        != 0
    {
        return Err(Error::Signature);
    }
    Ok(hmac_sha256(b"ntor-curve25519-sha256-1:key_extract", input))
}
pub(super) fn known_reply(id: u32) -> [u8; FIXED_CELL] {
    let mut frame = [0; FIXED_CELL];
    frame[..4].copy_from_slice(&id.to_be_bytes());
    frame[4..7].copy_from_slice(&[11, 0, 64]);
    frame[7..39].copy_from_slice(&SERVER);
    frame[39..71].copy_from_slice(&AUTH);
    frame
}
#[test]
fn independent_ntor_answer_and_refusals() {
    let id = 0x80000001;
    let mut frame = known_reply(id);
    assert_eq!(verify(id, ONION, [17; 32], &frame), Ok(SEED));
    assert!(verify(id + 1, ONION, [17; 32], &frame).is_err());
    assert!(verify(id, CLIENT, [17; 32], &frame).is_err());
    frame[39] ^= 1;
    assert!(verify(id, ONION, [17; 32], &frame).is_err());
    frame[7..39].fill(0);
    assert!(verify(id, ONION, [17; 32], &frame).is_err());
    frame[6] = 65;
    assert_eq!(verify(id, ONION, [17; 32], &frame), Err(Error::Cell));
}

// https://spec.torproject.org/tor-spec/setting-circuit-keys.html#kdf-rfc5869
pub(super) struct HopKeys(pub(super) [u8; 92], bool);
impl HopKeys {
    pub(super) fn expand(mut seed: [u8; 32]) -> Self {
        let mut keys = Self([0; 92], false);
        assert!(mrml_crypto::hkdf_expand(
            &seed,
            b"ntor-curve25519-sha256-1:key_expand",
            &mut keys.0
        ));
        mrml_crypto::erase_secret_bytes(&mut seed);
        keys
    }
    // Test observation only: Df, Db, Kf, Kb and the trailing nonce, in wire order.
    pub(super) fn take_relay_schedule(&mut self) -> Option<&[u8; 92]> {
        (!std::mem::replace(&mut self.1, true)).then_some(&self.0)
    }
    pub(super) fn evidence(&self) -> [u8; 32] {
        assert!(self.0[..20] != self.0[20..40] && self.0[40..56] != self.0[56..72]);
        mrml_crypto::Sha256::digest(&self.0)
    }
}
impl Drop for HopKeys {
    fn drop(&mut self) {
        mrml_crypto::erase_secret_bytes(&mut self.0);
    }
}
#[test]
fn classic_expansion_known_answer() {
    // Independent .NET HMACSHA256 expansion of the public 00..1f fixture.
    let expected = [
        0x1E, 0xBC, 0x77, 0x40, 0xE4, 0xD5, 0x04, 0x5E, 0x0B, 0x46, 0xF2, 0x96, 0x6B, 0xAB, 0xB4,
        0xD3, 0xEE, 0x9F, 0xD9, 0xF2, 0xBB, 0x97, 0x5D, 0xEE, 0x81, 0xA6, 0x29, 0x47, 0x6D, 0xD8,
        0xCD, 0x4F,
    ];
    assert!(HopKeys::expand(std::array::from_fn(|i| i as u8)).evidence() == expected);
}

pub(super) fn fresh_scalar() -> [u8; 32] {
    let mut scalar = [0; 32];
    mrml_runtime::fill_random(&mut scalar).expect("hosted fixture entropy");
    scalar
}

pub(super) fn exercise_fresh(
    channel: &mut super::checked::FixtureChannel,
    mut peer: super::TlsServerStream,
) {
    let mut clients = Vec::new();
    let mut servers = Vec::new();
    use super::relay::Outcome;
    let outcomes = [
        Outcome::Retryable,
        Outcome::Success,
        Outcome::Payload,
        Outcome::ChangedPayload,
        Outcome::WrongName,
    ];
    for outcome in outcomes {
        let (signals, [first_steps, middle_steps, exit_steps]) = super::relay::schedule();
        let (port, pin, onion, exit, worker) =
            super::relay::spawn_second(middle_steps, exit_steps, outcome);
        clients.push((onion, port, exit, signals, worker));
        servers.push((port, pin, first_steps));
    }
    let onion_secret = fresh_scalar();
    let onion = x25519_public(onion_secret);
    let server = std::thread::spawn(move || {
        let mut seeds = Vec::new();
        let mut first_reply = [0; FIXED_CELL];
        let mut first_x = [0; 32];
        let mut servers = servers.into_iter();
        for attempt in 0..=outcomes.len() {
            let mut request = [0; FIXED_CELL];
            let mut rest = &mut request[..];
            while !rest.is_empty() {
                let n = peer.read(rest).unwrap();
                assert_ne!(n, 0);
                rest = &mut rest[n..];
            }
            assert!(request[0] & 0x80 != 0 && request[4..9] == [10, 0, 2, 0, 84]);
            assert!(request[9..29] == NODE && request[29..61] == onion);
            let x: [u8; 32] = request[61..93].try_into().unwrap();
            if attempt == 0 {
                first_x = x;
            } else {
                assert!(x != first_x);
            }
            if attempt == outcomes.len() {
                // Replay even with the current wire ID: the fresh X must invalidate AUTH.
                assert!(first_reply[..4] != request[..4]);
                first_reply[..4].copy_from_slice(&request[..4]);
                peer.write_all(&first_reply).unwrap();
                break;
            }
            let ephemeral = fresh_scalar();
            let y = x25519_public(ephemeral);
            let xy = x25519_shared(ephemeral, x).unwrap();
            let xb = x25519_shared(onion_secret, x).unwrap();
            let input: &[&[u8]] = &[&xy, &xb, &NODE, &onion, &x, &y, PROTOCOL];
            let proof = hmac_sha256(b"ntor-curve25519-sha256-1:verify", input);
            let auth = hmac_sha256(
                b"ntor-curve25519-sha256-1:mac",
                &[&proof, &NODE, &onion, &y, &x, PROTOCOL, b"Server"],
            );
            let keys = HopKeys::expand(hmac_sha256(b"ntor-curve25519-sha256-1:key_extract", input));
            seeds.push(keys.evidence());
            let mut response = [0; FIXED_CELL];
            response[..4].copy_from_slice(&request[..4]);
            response[4..7].copy_from_slice(&[11, 0, 64]);
            response[7..39].copy_from_slice(&y);
            response[39..71].copy_from_slice(&auth);
            if attempt == 0 {
                first_reply = response;
            } else {
                assert!(response[..4] != first_reply[..4]);
                assert!(response[7..39] != first_reply[7..39]);
            }
            peer.write_all(&response).unwrap();
            {
                let (port, pin, steps) = servers.next().unwrap();
                super::relay::server(
                    &mut peer,
                    u32::from_be_bytes(request[..4].try_into().unwrap()),
                    &keys.0,
                    port,
                    pin,
                    steps,
                );
            }
        }
        seeds
    });
    let exchange = |channel: &mut super::checked::FixtureChannel| {
        let reservation = channel.reserve().unwrap();
        channel.check_first_hop(&reservation, onion, fresh_scalar())?;
        Ok::<_, Error>(reservation)
    };
    let mut evidence = Vec::new();
    let mut selected = None;
    let mut previous = None;
    for (attempt, (onion, port, exit, signals, worker)) in clients.into_iter().enumerate() {
        let ticket = exchange(channel).unwrap();
        if let Some(sequence) = previous {
            assert_ne!(sequence, ticket.sequence);
        }
        previous = Some(ticket.sequence);
        channel
            .exercise_extension(
                &ticket,
                onion,
                port,
                exit,
                &signals,
                outcomes[attempt],
                &mut selected,
            )
            .unwrap();
        worker.join().unwrap();
        evidence.push(channel.evidence(&ticket).unwrap());
        assert!(channel.retire(&ticket));
        assert!(
            channel
                .exercise_extension(
                    &ticket,
                    onion,
                    port,
                    exit,
                    &signals,
                    outcomes[attempt],
                    &mut selected
                )
                .is_err()
        );
        assert!(channel.evidence(&ticket).is_none());
    }
    assert!(evidence[0] != evidence[1]);
    assert!(matches!(exchange(channel), Err(Error::Signature)));
    assert!(server.join().unwrap().as_slice() == evidence.as_slice());
}
