//! Classic two-hop loopback relay fixture. State advances across the 509-byte cell boundary.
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
) {
    let (mut forward, mut backward) = directions(keys);
    stream.write_all(&forward.encode(id, 3, 10, &[])).unwrap();
    let mut reply = read_frame(|b| stream.read(b).unwrap());
    assert!(backward.decode(id, 3, 10, &mut reply).unwrap().is_empty());
    let secret = ntor::fresh_scalar();
    let mut req = ntor::create(id, onion, secret);
    req[9..29].copy_from_slice(&SECOND_ID);
    let mut data = vec![2, 0, 6, 127, 0, 0, 1, 0x23, 0x29, 2, 20];
    data[7..9].copy_from_slice(&port.to_be_bytes());
    data.extend(SECOND_ID);
    data.extend(&req[5..93]);
    stream.write_all(&forward.encode(id, 9, 14, &data)).unwrap();
    let mut reply = read_frame(|b| stream.read(b).unwrap());
    let extended = backward.decode(id, 3, 15, &mut reply).unwrap();
    assert_eq!(extended.len(), 66);
    let mut created = [0; FIXED_CELL];
    created[..4].copy_from_slice(&id.to_be_bytes());
    created[4] = 11;
    created[5..71].copy_from_slice(extended);
    assert!(ntor::verify_node(id, onion, secret, &created, &[0x43; 20]).is_err());
    let keys2 =
        ntor::HopKeys::expand(ntor::verify_node(id, onion, secret, &created, &SECOND_ID).unwrap());
    let (mut inner_f, mut inner_b) = directions(&keys2.0);
    for (cmd, data, reply_cmd, expected) in [
        (1, DEST, 4, &[127, 0, 0, 1, 0, 0, 0, 0][..]),
        (2, REQUEST, 2, RESPONSE),
        (3, &[6][..], 3, &[6][..]),
    ] {
        let mut cell = inner_f.encode(id, 3, cmd, data);
        forward.crypt(&mut cell[5..]);
        stream.write_all(&cell).unwrap();
        let mut cell = read_frame(|b| stream.read(b).unwrap());
        assert_eq!(cell[..4], id.to_be_bytes());
        backward.crypt(&mut cell[5..]);
        assert_eq!(
            inner_b.decode(id, 3, reply_cmd, &mut cell).unwrap(),
            expected
        );
    }
}
const SECOND_ID: [u8; 20] = [0x42; 20];
const DEST: &[u8] = b"update.invalid:80\0";
const REQUEST: &[u8] =
    b"GET /release HTTP/1.1\r\nHost: update.invalid\r\nConnection: close\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const OUTBOUND: u32 = 0x80000401;

fn second_answer(handshake: &[u8], onion_secret: [u8; 32]) -> (Vec<u8>, ntor::HopKeys) {
    use mrml_crypto::{hmac_sha256, x25519_public, x25519_shared};
    let onion = x25519_public(onion_secret);
    assert!(
        handshake.len() == 88
            && handshake[..4] == [0, 2, 0, 84]
            && handshake[4..24] == SECOND_ID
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
        &[&xy, &xb, &SECOND_ID, &onion, &x, &y, p],
    );
    let tag = hmac_sha256(
        b"ntor-curve25519-sha256-1:mac",
        &[&verify, &SECOND_ID, &onion, &y, &x, p, b"Server"],
    );
    let mut reply = vec![0, 64];
    reply.extend(y);
    reply.extend(tag);
    (
        reply,
        ntor::HopKeys::expand(hmac_sha256(
            b"ntor-curve25519-sha256-1:key_extract",
            &[&xy, &xb, &SECOND_ID, &onion, &x, &y, p],
        )),
    )
}
pub(super) fn server(
    stream: &mut TlsServerStream,
    id: u32,
    keys: &[u8; 92],
    port: u16,
    pin: [u8; 32],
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
    super::super::auth0003::initiate(&mut mismatch, Some(prior));
    drop(mismatch);
    let mut next = TlsClientStream::connect_resolved("localhost", [127, 0, 0, 1], port).unwrap();
    assert_eq!(next.verified_peer_leaf_sha256(), Some(&pin));
    super::super::auth0003::initiate(&mut next, None);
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
    for _ in 0..3 {
        let mut cell = read_frame(|b| stream.read(b).unwrap());
        assert!(cell[..4] == id.to_be_bytes() && cell[4] == 3);
        forward.crypt(&mut cell[5..]);
        cell[..4].copy_from_slice(&OUTBOUND.to_be_bytes());
        next.write_all(&cell).unwrap();
        let mut cell = read_frame(|b| next.read(b).unwrap());
        assert!(cell[..4] == OUTBOUND.to_be_bytes() && cell[4] == 3);
        backward.crypt(&mut cell[5..]);
        cell[..4].copy_from_slice(&id.to_be_bytes());
        stream.write_all(&cell).unwrap();
    }
}

// The only permitted exit maps this synthetic destination to an ephemeral loopback listener.
pub(super) fn spawn_second() -> (u16, [u8; 32], [u8; 32], std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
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
        assert!(!super::super::auth0003::accept(&mut mismatch, pin));
        drop(mismatch);
        let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        assert!(super::super::auth0003::accept(&mut tls, pin));
        let create = read_frame(|b| tls.read(b).unwrap());
        assert!(create[..4] == OUTBOUND.to_be_bytes() && create[4] == 10);
        let (reply, keys) = second_answer(&create[5..93], secret);
        let mut frame = [0; FIXED_CELL];
        frame[..4].copy_from_slice(&OUTBOUND.to_be_bytes());
        frame[4] = 11;
        frame[5..71].copy_from_slice(&reply);
        tls.write_all(&frame).unwrap();
        let (mut forward, mut backward) = directions(&keys.0);
        let mut begin = read_frame(|b| tls.read(b).unwrap());
        assert_eq!(forward.decode(OUTBOUND, 3, 1, &mut begin).unwrap(), DEST);
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut observed = Vec::new();
            (&mut s)
                .take((REQUEST.len() + 1) as u64)
                .read_to_end(&mut observed)
                .unwrap();
            assert_eq!(observed, REQUEST);
            s.write_all(RESPONSE).unwrap();
        });
        let mut exit = std::net::TcpStream::connect(address).unwrap();
        tls.write_all(&backward.encode(OUTBOUND, 3, 4, &[127, 0, 0, 1, 0, 0, 0, 0]))
            .unwrap();
        let mut data = read_frame(|b| tls.read(b).unwrap());
        exit.write_all(forward.decode(OUTBOUND, 3, 2, &mut data).unwrap())
            .unwrap();
        exit.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        exit.take(499).read_to_end(&mut answer).unwrap();
        assert!(answer.len() <= 498);
        tls.write_all(&backward.encode(OUTBOUND, 3, 2, &answer))
            .unwrap();
        let mut end = read_frame(|b| tls.read(b).unwrap());
        assert_eq!(forward.decode(OUTBOUND, 3, 3, &mut end).unwrap(), &[6]);
        tls.write_all(&backward.encode(OUTBOUND, 3, 3, &[6]))
            .unwrap();
        endpoint.join().unwrap();
    });
    (port, pin, onion, worker)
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
