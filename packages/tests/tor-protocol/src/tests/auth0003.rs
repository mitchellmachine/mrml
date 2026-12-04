// Offline AUTH0003 body verification. The caller owns the TLS stream and the
// exact transcript bytes through AUTH_CHALLENGE / immediately before AUTHENTICATE.
use super::*;

struct LinkEvidence<'a> {
    client_cid: [u8; 32],
    server_sid: [u8; 32],
    client_identity: [u8; 32],
    server_identity: [u8; 32],
    responder_log: &'a [u8],
    initiator_log: &'a [u8],
    server_leaf_hash: [u8; 32],
    binding: [u8; 32],
}

impl LinkEvidence<'_> {
    fn prefix(&self) -> Vec<u8> {
        let mut out = b"AUTH0003".to_vec();
        for value in [
            self.client_cid,
            self.server_sid,
            self.client_identity,
            self.server_identity,
            Sha256::digest(self.responder_log),
            Sha256::digest(self.initiator_log),
            self.server_leaf_hash,
            self.binding,
        ] {
            out.extend(value);
        }
        out
    }

    fn verify(&self, body: &[u8], signing: &[u8], link: &[u8], time: u64) -> bool {
        // The AUTHENTICATE cell's authentication length is an unsigned 16-bit field.
        if body.len() > u16::MAX as usize {
            return false;
        }
        let Some((signed, sig)) = body.split_last_chunk::<64>() else {
            return false;
        };
        let prefix = self.prefix();
        if signed.len() < prefix.len() + 24 || !signed.starts_with(&prefix) {
            return false;
        }
        let Ok(signing_key) = verify_certificate(signing, 4, &self.client_identity, time) else {
            return false;
        };
        let Ok(link_key) = verify_certificate(link, 6, &signing_key, time) else {
            return false;
        };
        ed25519_verify(&link_key, signed, sig)
    }
}

#[test]
fn requires_certified_initiator_and_exact_link_evidence() {
    let seed = [43; 32];
    let signing = first(2);
    let link = cert(6, 1, ed25519_public(&seed), &SIGN, 2, &[]);
    let mut evidence = LinkEvidence {
        client_cid: CLIENT_CID,
        server_sid: SERVER_SID,
        client_identity: ed25519_public(&ID),
        server_identity: [1; 32],
        responder_log: b"fixture responder log",
        initiator_log: b"fixture initiator log",
        server_leaf_hash: [2; 32],
        binding: [3; 32],
    };
    let mut body = evidence.prefix();
    body.extend([4; 24]);
    body.extend(b"signed extension");
    body.extend(ed25519_sign(&seed, &body));
    assert!(evidence.verify(&body, &signing, &link, 7199));
    assert!(!evidence.verify(&body, &signing, &link, 7200));
    let other = cert(6, 1, ed25519_public(&[44; 32]), &SIGN, 2, &[]);
    assert!(!evidence.verify(&body, &signing, &other, 7199));
    evidence.binding[0] ^= 1;
    assert!(!evidence.verify(&body, &signing, &link, 7199));
    evidence.binding[0] ^= 1;
    evidence.initiator_log = b"different fixture initiator log";
    assert!(!evidence.verify(&body, &signing, &link, 7199));
}

// Exact fixture profile, with one offered authentication method and no padding.
// These public RSA key fingerprints identify inert fixture inputs only.
const CLIENT_CID: [u8; 32] = [
    220, 133, 81, 63, 104, 193, 131, 160, 93, 87, 136, 3, 222, 51, 234, 170, 76, 99, 149, 57, 72,
    84, 184, 2, 125, 233, 188, 109, 170, 224, 23, 128,
];
const SERVER_SID: [u8; 32] = [
    111, 238, 188, 30, 117, 19, 101, 126, 171, 136, 43, 182, 174, 230, 134, 202, 253, 112, 92, 233,
    210, 207, 47, 207, 218, 224, 148, 245, 21, 30, 0, 241,
];
const EXIT_CID: [u8; 32] = [
    117, 160, 232, 89, 150, 43, 122, 89, 134, 238, 116, 211, 114, 56, 4, 121, 172, 8, 17, 18, 134,
    179, 241, 190, 82, 62, 68, 105, 248, 48, 6, 72,
];
const RELAY_ID: [u8; 32] = [81; 32];
const RELAY_SIGN: [u8; 32] = [82; 32];
const AUTH_KEY: [u8; 32] = [83; 32];

#[derive(Clone, Copy)]
pub(super) enum Link {
    FirstToMiddle,
    MiddleToExit,
}
impl Link {
    fn seeds(self) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        match self {
            Self::FirstToMiddle => (ID, SIGN, AUTH_KEY, RELAY_ID, RELAY_SIGN),
            Self::MiddleToExit => (RELAY_ID, RELAY_SIGN, [84; 32], [85; 32], [86; 32]),
        }
    }
    fn fingerprints(self) -> ([u8; 32], [u8; 32]) {
        match self {
            Self::FirstToMiddle => (CLIENT_CID, SERVER_SID),
            Self::MiddleToExit => (SERVER_SID, EXIT_CID),
        }
    }
}
fn evidence<'a>(
    path: Link,
    client: &'a [u8],
    server: &'a [u8],
    leaf: [u8; 32],
    binding: [u8; 32],
) -> LinkEvidence<'a> {
    LinkEvidence {
        client_cid: path.fingerprints().0,
        server_sid: path.fingerprints().1,
        client_identity: ed25519_public(&path.seeds().0),
        server_identity: ed25519_public(&path.seeds().3),
        initiator_log: client,
        responder_log: server,
        server_leaf_hash: leaf,
        binding,
    }
}

fn cell(command: u8, payload: &[u8]) -> Vec<u8> {
    let mut cell = vec![0, 0, 0, 0, command];
    cell.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    cell.extend(payload);
    cell
}

fn read_exact(mut read: impl FnMut(&mut [u8]) -> usize, size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size];
    let mut at = 0;
    while at < size {
        let n = read(&mut bytes[at..]);
        assert!(n > 0);
        at += n;
    }
    bytes
}

fn read_cell(mut read: impl FnMut(&mut [u8]) -> usize, command: u8) -> Vec<u8> {
    let mut header = read_exact(&mut read, 7);
    assert_eq!(header[..5], [0, 0, 0, 0, command]);
    let length = u16::from_be_bytes([header[5], header[6]]) as usize;
    assert!(length <= 2048);
    header.extend(read_exact(read, length));
    header
}

fn initiator_certs(path: Link) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (id, signer, auth, _, _) = path.seeds();
    let signing = cert(
        4,
        1,
        ed25519_public(&signer),
        &id,
        2,
        &[(4, 0, &ed25519_public(&id))],
    );
    let link = cert(6, 1, ed25519_public(&auth), &signer, 2, &[]);
    let mut body = vec![2];
    for (kind, record) in [(4, &signing), (6, &link)] {
        body.push(kind);
        body.extend(u16::try_from(record.len()).unwrap().to_be_bytes());
        body.extend(record);
    }
    (cell(129, &body), signing, link)
}

pub(super) fn initiate(
    path: Link,
    stream: &mut mrml_tls::TlsClientStream,
    previous: Option<[u8; 32]>,
) {
    let offer = crate::tor_versions::initial_offer();
    stream.write_all(&offer).unwrap();
    let mut client_log = offer.to_vec();
    let mut read = |b: &mut [u8]| stream.read(b).unwrap();
    let mut server_log = read_exact(&mut read, offer.len());
    assert_eq!(server_log, offer);
    let certs = read_cell(&mut read, 129);
    let challenge = read_cell(&mut read, 130);
    assert!(challenge.len() == 43 && challenge[39..] == [0, 1, 0, 3]);
    server_log.extend(&certs);
    server_log.extend(challenge);
    let netinfo: [u8; 514] = read_exact(&mut read, 514).try_into().unwrap();
    super::session_join::validate_netinfo(&netinfo).unwrap();
    let leaf = *stream.verified_peer_leaf_sha256().unwrap();
    assert!(certified_leaf_digest(&certs, &ed25519_public(&path.seeds().3), 7199).unwrap() == leaf);
    let (client_certs, _, _) = initiator_certs(path);
    stream.write_all(&client_certs).unwrap();
    client_log.extend(client_certs);
    let binding =
        previous.unwrap_or_else(|| stream.tor_auth0003_binding(&path.fingerprints().0).unwrap());
    let mut signed = evidence(path, &client_log, &server_log, leaf, binding).prefix();
    let mut rand = [0; 24];
    mrml_runtime::fill_random(&mut rand).unwrap();
    signed.extend(rand);
    signed.extend(ed25519_sign(&path.seeds().2, &signed));
    let mut payload = vec![0, 3];
    payload.extend(u16::try_from(signed.len()).unwrap().to_be_bytes());
    payload.extend(signed);
    stream.write_all(&cell(131, &payload)).unwrap();
    stream
        .write_all(&super::session_join::client_netinfo([127, 0, 0, 1]))
        .unwrap();
}

pub(super) fn accept(path: Link, stream: &mut mrml_tls::TlsServerStream, leaf: [u8; 32]) -> bool {
    let offer = crate::tor_versions::initial_offer();
    let mut client_log = read_exact(|b| stream.read(b).unwrap(), offer.len());
    assert_eq!(client_log, offer);
    let id = ed25519_public(&path.seeds().3);
    let certs = certs_frame(
        &cert(
            4,
            1,
            ed25519_public(&path.seeds().4),
            &path.seeds().3,
            2,
            &[(4, 0, &id)],
        ),
        &cert(5, 3, leaf, &path.seeds().4, 2, &[]),
    );
    let mut challenge = [0; 36];
    mrml_runtime::fill_random(&mut challenge[..32]).unwrap();
    challenge[32..].copy_from_slice(&[0, 1, 0, 3]);
    let mut server_log = offer.to_vec();
    server_log.extend(certs);
    server_log.extend(cell(130, &challenge));
    stream.write_all(&server_log).unwrap();
    stream
        .write_all(&super::session_join::client_netinfo([127, 0, 0, 1]))
        .unwrap();
    let mut read = |b: &mut [u8]| stream.read(b).unwrap();
    let received = read_cell(&mut read, 129);
    let (expected, signing, link) = initiator_certs(path);
    if received != expected {
        return false;
    }
    client_log.extend(received);
    let auth = read_cell(&mut read, 131);
    let Some([0, 3, hi, lo, body @ ..]) = auth.get(7..) else {
        return false;
    };
    let Some(body) = body.get(..usize::from(u16::from_be_bytes([*hi, *lo]))) else {
        return false;
    };
    let valid = evidence(
        path,
        &client_log,
        &server_log,
        leaf,
        stream.tor_auth0003_binding(&path.fingerprints().0).unwrap(),
    )
    .verify(body, &signing, &link, 7199);
    if !valid {
        return false;
    }
    let netinfo = read_exact(|b| stream.read(b).unwrap(), 514);
    super::session_join::validate_netinfo(netinfo.as_slice().try_into().unwrap()).is_ok()
}

pub(super) fn prior_binding(stream: &mrml_tls::TlsClientStream) -> [u8; 32] {
    stream.tor_auth0003_binding(&CLIENT_CID).unwrap()
}
