//! Classic three-hop loopback relay fixture. State advances across the 509-byte cell boundary.
use super::super::auth0003::{self, Link};
use super::{Error, FIXED_CELL, TlsClientStream, TlsServerStream, ntor};
use crate::tor_sha1::Sha1;
use mrml_crypto::{aes128_encrypt_block, erase_secret_bytes};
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
        assert!(data.len() <= 498);
        let mut f = [0; FIXED_CELL];
        f[..4].copy_from_slice(&id.to_be_bytes());
        f[4] = outer;
        f[5] = cmd;
        if matches!(cmd, 1 | 2 | 3 | 4) {
            f[8..10].copy_from_slice(&1u16.to_be_bytes());
        }
        f[14..16].copy_from_slice(&(data.len() as u16).to_be_bytes());
        f[16..16 + data.len()].copy_from_slice(data);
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
        if f[..4] != id.to_be_bytes() || f[4] != outer {
            return Err(Error::Cell);
        }
        self.crypt(&mut f[5..]);
        let tag: [u8; 4] = f[10..14].try_into().unwrap();
        f[10..14].fill(0);
        let mut candidate = self.digest.clone();
        candidate.update(&f[5..]);
        if tag != candidate.clone().finalize()[..4]
            || f[5] != cmd
            || f[6..8] != [0; 2]
            || f[8..10] != u16::from(matches!(cmd, 1 | 2 | 3 | 4)).to_be_bytes()
        {
            return Err(Error::Cell);
        }
        let len = u16::from_be_bytes([f[14], f[15]]) as usize;
        let data = f.get(16..16 + len).ok_or(Error::Cell)?;
        self.digest = candidate;
        Ok(data)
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
pub(super) fn client(
    stream: &mut TlsClientStream,
    id: u32,
    keys: &[u8; 92],
    onion: [u8; 32],
    port: u16,
    exit: Exit,
    signals: &Signals,
    outcome: Outcome,
    selected: &mut Option<PayloadRecord>,
) {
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
    let mut io = CircuitIo {
        stream,
        id,
        forward: [forward, middle_f, inner_f],
        backward: [backward, middle_b, inner_b],
        signals,
    };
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

fn relay_answer(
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

pub(super) fn spawn_second(
    steps: Steps,
    exit_steps: Steps,
    outcome: Outcome,
) -> FixtureRelay {
    let (exit, exit_pin, exit_worker) = spawn_exit(exit_steps, outcome);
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
    FixtureRelay { port, pin, onion, exit, worker }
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
fn spawn_exit(steps: Steps, outcome: Outcome) -> (Exit, [u8; 32], std::thread::JoinHandle<()>) {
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

struct CircuitIo<'a> {
    stream: &'a mut TlsClientStream,
    id: u32,
    forward: [Direction; 3],
    backward: [Direction; 3],
    signals: &'a Signals,
}
impl CircuitIo<'_> {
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
}
impl Outcome {
    fn payload(self) -> bool {
        matches!(self, Self::Payload | Self::ChangedPayload)
    }
}
fn loopback_fixture() -> std::path::PathBuf {
    std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap().into()
}
