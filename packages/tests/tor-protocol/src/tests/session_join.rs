//! Isolated post-negotiation CERTS step. The fixture owner holds selection,
//! verification time and the only TLS stream. No usable channel escapes.
//! Production needs an authenticated directory selection, trusted time and
//! an admitted transport owned throughout link negotiation and authorization.
use super::*;
use mrml_tls::{TlsClientStream, TlsServerConfig, TlsServerStream};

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

    fn check(mut self) -> Result<(), Error> {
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
        Ok(())
    }
}

#[test]
#[ignore = "requires disposable localhost chains a and b and a process-local CA bundle"]
fn checks_certs_from_the_owned_tls_session() {
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_TLS_LEAF_FIXTURE").unwrap());
    let run = |peer: &str, selected_identity, now, certified_leaf| {
        let config = TlsServerConfig::from_pem(
            &std::fs::read(dir.join(format!("{peer}-chain.pem"))).unwrap(),
            &std::fs::read(dir.join(format!("{peer}.key"))).unwrap(),
        )
        .unwrap();
        let second = cert(5, 3, certified_leaf, &SIGN, 2, &[]);
        let cell = certs_frame(&first(3), &second);
        let listener = mrml_runtime::TcpListener::bind([127, 0, 0, 1], 0).unwrap();
        let port = listener.local_port().unwrap();
        let server = std::thread::spawn(move || {
            let socket = listener.accept().unwrap();
            TlsServerStream::accept(socket, &config)
                .unwrap()
                .write_all(&cell)
                .unwrap();
        });
        let stream = TlsClientStream::connect_resolved("localhost", [127, 0, 0, 1], port).unwrap();
        let result = PendingResponder {
            stream,
            selected_identity,
            now,
        }
        .check();
        server.join().unwrap();
        result
    };
    let id = ed25519_public(&ID);
    let a = Sha256::digest(&std::fs::read(dir.join("a.der")).unwrap());
    let b = Sha256::digest(&std::fs::read(dir.join("b.der")).unwrap());
    assert_ne!(a, b);
    assert_eq!(run("a", id, 7199, a), Ok(()));
    assert_eq!(run("b", id, 7199, b), Ok(()));
    assert_eq!(run("b", id, 7199, a), Err(Error::Leaf));
    assert_eq!(
        run("a", ed25519_public(&SIGN), 7199, a),
        Err(Error::SignerExtension)
    );
    assert_eq!(run("a", id, 7200, a), Err(Error::Expired));
}
