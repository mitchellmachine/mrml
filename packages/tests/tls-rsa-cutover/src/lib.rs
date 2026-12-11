#[cfg(test)]
mod tests {
    use mrml_tls::{
        Certificate, CertificateError, TlsClientStream, TlsError, TlsServerConfig, TlsServerStream,
        X25519_MLKEM768, verify_server_chain_at,
    };
    use std::path::{Path, PathBuf};

    fn fixtures() -> PathBuf {
        std::env::var_os("MRML_TLS_CONTROLLED_FIXTURE")
            .map(PathBuf::from)
            .expect("local disposable certificate fixtures are required")
    }

    fn read_fixture(root: &Path, name: &str) -> Vec<u8> {
        std::fs::read(root.join(name)).unwrap()
    }

    fn serve(root: &Path, chain_name: &str, https: bool) -> u16 {
        let chain = read_fixture(root, chain_name);
        let key = read_fixture(root, "leaf.key");
        let config = TlsServerConfig::from_pem(&chain, &key).unwrap();
        let listener = mrml_runtime::TcpListener::bind([127, 0, 0, 1], 0).unwrap();
        let port = listener.local_port().unwrap();
        std::thread::spawn(move || {
            let socket = listener.accept().unwrap();
            if let Ok(mut tls) = TlsServerStream::accept(socket, &config) {
                if https {
                    let mut request = [0; 2048];
                    let length = tls.read(&mut request).unwrap();
                    assert!(request[..length].starts_with(b"GET /cutover HTTP/1.1\r\n"));
                    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nRSA")
                        .unwrap();
                }
            }
        });
        port
    }

    #[test]
    fn client_hello_advertises_only_supported_rsa_signatures() {
        let (_, hello) = mrml_tls::QuicTlsClientHandshake::new("localhost", &[]).unwrap();
        fn field<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
            let (length, rest) = bytes.split_at(2);
            let length = u16::from_be_bytes(length.try_into().unwrap()) as usize;
            let (value, rest) = rest.split_at(length);
            *bytes = rest;
            value
        }
        assert_eq!(hello[38], 0);
        let mut fields = &hello[39..];
        field(&mut fields);
        fields = &fields[1 + usize::from(fields[0])..];
        let mut extensions = field(&mut fields);
        let mut handshake = None;
        let mut certificate = None;
        while !extensions.is_empty() {
            let (kind, rest) = extensions.split_at(2);
            extensions = rest;
            let value = field(&mut extensions);
            match kind {
                [0, 13] => assert!(handshake.replace(value).is_none()),
                [0, 50] => assert!(certificate.replace(value).is_none()),
                _ => {}
            }
        }
        assert_eq!(handshake, Some(&[0, 2, 8, 4][..]));
        assert_eq!(certificate, Some(&[0, 2, 4, 1][..]));
    }

    #[test]
    #[ignore = "requires local disposable RSA and P-256 issuer fixtures"]
    fn authenticated_https_and_hybrid_tls_refuse_legacy_material() {
        let fixtures = fixtures();
        let rsa_root = read_fixture(&fixtures, "root.der");
        let ec_root = read_fixture(&fixtures, "ec-root.der");
        let rsa = Certificate::parse(&rsa_root).unwrap();
        assert!(matches!(
            Certificate::parse(&ec_root),
            Err(CertificateError::UnsupportedAlgorithm)
        ));
        for scheme in [0x0403, 0x0503] {
            assert_eq!(
                rsa.verify_tls13_server_certificate_verify(&[1; 32], scheme, &[1]),
                Err(CertificateError::UnsupportedAlgorithm)
            );
        }

        let connect = |chain, host| {
            let port = serve(&fixtures, chain, false);
            TlsClientStream::connect_resolved(host, [127, 0, 0, 1], port)
        };
        assert_eq!(
            connect("root-chain.pem", "localhost")
                .unwrap()
                .negotiated_group(),
            X25519_MLKEM768
        );
        assert!(matches!(
            connect("root-chain.pem", "wrong.invalid"),
            Err(TlsError::Certificate)
        ));
        let legacy_leaf = read_fixture(&fixtures, "ec-root-leaf.der");
        assert!(matches!(
            Certificate::parse(&legacy_leaf),
            Err(CertificateError::UnsupportedAlgorithm)
        ));
        assert!(connect("ec-root-chain.pem", "localhost").is_err());

        let now = mrml_runtime::unix_time_seconds().unwrap();
        let rsa_leaf = read_fixture(&fixtures, "root-leaf.der");
        let chain = [&rsa_leaf[..], &rsa_root[..]];
        let mixed_roots = [&ec_root[..], &rsa_root[..]];
        verify_server_chain_at(&chain, &mixed_roots, now, 8).unwrap();
        assert_eq!(
            verify_server_chain_at(&chain, &mixed_roots, rsa.not_after() + 1, 8),
            Err(CertificateError::Expired)
        );
        let leaf = Certificate::parse(&rsa_leaf).unwrap();
        assert_eq!(
            leaf.verify_time(leaf.not_after() + 1),
            Err(CertificateError::Expired)
        );
        assert!(verify_server_chain_at(&chain, &mixed_roots[..1], now, 8).is_err());

        let port = serve(&fixtures, "root-chain.pem", true);
        let mut response = mrml_http::Client::new()
            .get(&format!("https://localhost:{port}/cutover"), &[])
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(&response.read_to_end(1024).unwrap()[..], b"RSA");
    }
}
