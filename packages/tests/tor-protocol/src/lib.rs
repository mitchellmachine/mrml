//! Offline Ed25519 chain check. Inputs stand in for independent directory,
//! clock, and TLS-handshake evidence. Success grants no channel capability.
//! https://spec.torproject.org/cert-spec.html
//! https://spec.torproject.org/tor-spec/negotiating-channels.html#authenticating-the-responder-from-its-certs
#![forbid(unsafe_code)]
use mrml_tor::wire::certs as tor_certs;
#[cfg(test)]
mod tor_sha1;
#[cfg(test)]
use mrml_tor::wire::versions as tor_versions;
use mrml_crypto::{Sha256, ed25519_verify};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Cell,
    Format,
    Expired,
    SignerExtension,
    CriticalExtension,
    Signature,
    Leaf,
}

fn verify_certificate(
    bytes: &[u8],
    purpose: u8,
    issuer: &[u8; 32],
    now: u64,
) -> Result<[u8; 32], Error> {
    let (fields, signature) = bytes.split_last_chunk::<64>().ok_or(Error::Format)?;
    let (header, mut extensions) = fields.split_first_chunk::<40>().ok_or(Error::Format)?;
    // Older encoders used key type 1 for TLS certificate digests as well.
    if header[0] != 1
        || header[1] != purpose
        || !(header[6] == 1 || (purpose == 5 && header[6] == 3))
    {
        return Err(Error::Format);
    }
    let expiry_hours = u32::from_be_bytes(header[2..6].try_into().unwrap());
    if now >= u64::from(expiry_hours) * 3600 {
        return Err(Error::Expired);
    }
    let mut has_issuer = false;
    for _ in 0..header[39] {
        let ([hi, lo, kind, flags], data) =
            extensions.split_first_chunk::<4>().ok_or(Error::Format)?;
        let (value, tail) = data
            .split_at_checked(u16::from_be_bytes([*hi, *lo]) as usize)
            .ok_or(Error::Format)?;
        if *kind == 4 {
            if value != issuer {
                return Err(Error::SignerExtension);
            }
            has_issuer = true;
        } else if flags & 1 != 0 {
            return Err(Error::CriticalExtension);
        }
        extensions = tail;
    }
    if !extensions.is_empty() {
        return Err(Error::Format);
    }
    if purpose == 4 && !has_issuer {
        return Err(Error::SignerExtension);
    }
    if !ed25519_verify(issuer, fields, signature) {
        return Err(Error::Signature);
    }
    Ok(header[7..39].try_into().unwrap())
}

pub fn check_chain(
    cell: &[u8],
    expected_identity: &[u8; 32],
    presented_leaf_der: &[u8],
    unix_seconds: u64,
) -> Result<(), Error> {
    let certified = certified_leaf_digest(cell, expected_identity, unix_seconds)?;
    if presented_leaf_der.is_empty() || Sha256::digest(presented_leaf_der) != certified {
        return Err(Error::Leaf);
    }
    Ok(())
}

fn certified_leaf_digest(
    cell: &[u8],
    expected_identity: &[u8; 32],
    unix_seconds: u64,
) -> Result<[u8; 32], Error> {
    let certs = tor_certs::select(cell).map_err(|_| Error::Cell)?;
    let signing_key = verify_certificate(
        certs.identity_to_signing,
        4,
        expected_identity,
        unix_seconds,
    )?;
    verify_certificate(certs.signing_to_tls, 5, &signing_key, unix_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_crypto::{ed25519_public, ed25519_sign};

    const ID: [u8; 32] = [21; 32];
    const SIGN: [u8; 32] = [34; 32];
    const LEAF: &[u8] = b"inert leaf bytes";
    fn cert(
        purpose: u8,
        key_type: u8,
        subject: [u8; 32],
        issuer: &[u8; 32],
        hours: u32,
        extensions: &[(u8, u8, &[u8])],
    ) -> Vec<u8> {
        let mut data = vec![1, purpose];
        data.extend(hours.to_be_bytes());
        data.push(key_type);
        data.extend(subject);
        data.push(extensions.len() as u8);
        for &(kind, flags, value) in extensions {
            data.extend((value.len() as u16).to_be_bytes());
            data.extend([kind, flags]);
            data.extend(value);
        }
        data.extend(ed25519_sign(issuer, &data));
        data
    }
    fn check(
        first: &[u8],
        second: &[u8],
        id: &[u8; 32],
        leaf: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        check_chain(&certs_frame(first, second), id, leaf, now)
    }

    fn certs_frame(first: &[u8], second: &[u8]) -> Vec<u8> {
        let mut body = vec![2];
        for (kind, data) in [(4, first), (5, second)] {
            body.push(kind);
            body.extend((data.len() as u16).to_be_bytes());
            body.extend(data);
        }
        let mut frame = vec![0, 0, 0, 0, 129];
        frame.extend((body.len() as u16).to_be_bytes());
        frame.extend(body);
        frame
    }
    mod auth0003;
    mod session_join;
    fn first(hours: u32) -> Vec<u8> {
        cert(
            4,
            1,
            ed25519_public(&SIGN),
            &ID,
            hours,
            &[(4, 0, &ed25519_public(&ID))],
        )
    }
    #[test]
    fn chain_and_compatibility() {
        for key_type in [1, 3] {
            let second = cert(
                5,
                key_type,
                Sha256::digest(LEAF),
                &SIGN,
                2,
                &[(88, 0, b"ignored"), (4, 1, &ed25519_public(&SIGN))],
            );
            let id = ed25519_public(&ID);
            assert_eq!(check(&first(3), &second, &id, LEAF, 7199), Ok(()));
            assert_eq!(
                check(&first(3), &second, &id, LEAF, 7200),
                Err(Error::Expired)
            );
            assert_eq!(
                check(&first(1), &second, &id, LEAF, 3600),
                Err(Error::Expired)
            );
            assert_eq!(
                check(&first(3), &second, &id, b"other", 0),
                Err(Error::Leaf)
            );
            assert_eq!(
                check(&first(3), &second, &ed25519_public(&SIGN), LEAF, 0),
                Err(Error::SignerExtension)
            );
        }
    }
    #[test]
    fn rejects_signed_substitutions_and_extensions() {
        let id = ed25519_public(&ID);
        let hash = Sha256::digest(LEAF);
        let a = first(2);
        for (b, error) in [
            (cert(5, 3, hash, &ID, 2, &[]), Error::Signature),
            (cert(4, 1, hash, &SIGN, 2, &[]), Error::Format),
            (cert(5, 2, hash, &SIGN, 2, &[]), Error::Format),
            (
                cert(5, 3, hash, &SIGN, 2, &[(4, 0, &id)]),
                Error::SignerExtension,
            ),
            (
                cert(5, 3, hash, &SIGN, 2, &[(70, 1, b"")]),
                Error::CriticalExtension,
            ),
        ] {
            assert_eq!(check(&a, &b, &id, LEAF, 0), Err(error));
        }
        let b = cert(5, 3, hash, &SIGN, 2, &[]);
        assert_eq!(check(&a, &b, &id, LEAF, 0), Ok(()));
        let missing = cert(4, 1, ed25519_public(&SIGN), &ID, 2, &[]);
        assert_eq!(
            check(&missing, &b, &id, LEAF, 0),
            Err(Error::SignerExtension)
        );
        let mut bad = a;
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(check(&bad, &b, &id, LEAF, 0), Err(Error::Signature));
    }
}

pub mod authority_netdoc;
pub mod microdesc_consensus;
