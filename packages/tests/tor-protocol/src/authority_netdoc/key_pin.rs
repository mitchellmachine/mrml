//! Local offline subset: PKCS#1 RSA-2048, full-width modulus, exponent 65537.
//! A match says only that the identity field contains the independently supplied key.
use super::{parse, utc};

const DER_LEN: usize = 270;

fn public_key(armor: &str) -> Option<[u8; DER_LEN]> {
    let body = armor.strip_prefix("-----BEGIN RSA PUBLIC KEY-----\n")?
        .strip_suffix("-----END RSA PUBLIC KEY-----\n")?;
    let mut result = [0; DER_LEN];
    let mut offset = 0;
    let mut lines = body.lines().peekable();
    while let Some(line) = lines.next() {
        if line.len() != if lines.peek().is_some() { 64 } else { 40 } {
            return None;
        }
        for group in line.as_bytes().chunks_exact(4) {
            let mut word = 0u32;
            for &c in group {
                let value = match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
                word = (word << 6) | u32::from(value);
            }
            result.get_mut(offset..offset + 3)?.copy_from_slice(&word.to_be_bytes()[1..]);
            offset += 3;
        }
    }
    // For this width and exponent all tags, lengths and the sign octet are fixed.
    (offset == DER_LEN && result[..9] == [0x30, 0x82, 1, 10, 2, 0x82, 1, 1, 0]
        && result[9] & 0x80 != 0 && result[264] & 1 == 1
        && result[265..] == [2, 3, 1, 0, 1]).then_some(result)
}

fn matches_identity(document: &[u8], pin: &[u8], now: &str) -> Option<bool> {
    let cert = parse(document)?;
    let start = utc(cert.published)?;
    let end = utc(cert.expires)?;
    let now = utc(now)?;
    if !(start <= now && now < end) {
        return None;
    }
    let identity = public_key(cert.identity)?;
    let signing = public_key(cert.signing)?;
    if signing == identity {
        return None;
    }
    Some(identity.as_slice() == pin)
}

#[test]
fn parser_hands_off_full_identity_key_with_bounded_validity() {
    let encoded = "MIIBCgKCAQEAtbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tQIDAQAB";
    let wrap = |s: &str| s.as_bytes().chunks(64).map(|row| std::str::from_utf8(row).unwrap()).collect::<Vec<_>>().join("\n");
    let doc = super::tests::document().1.replace("BAUG", &wrap(encoded))
        .replace("AQID", &wrap(&encoded.replacen("tbW1", "trW1", 1)));
    let mut pin = [0xb5; DER_LEN];
    pin[..9].copy_from_slice(&[0x30, 0x82, 1, 10, 2, 0x82, 1, 1, 0]);
    pin[265..].copy_from_slice(&[2, 3, 1, 0, 1]);
    let start = "2026-01-01 00:00:00";
    let check = |doc: &str, now| matches_identity(doc.as_bytes(), &pin, now);
    assert_eq!(check(&doc, start), Some(true));
    let mut wrong = pin;
    wrong[64] ^= 1;
    assert_eq!(matches_identity(doc.as_bytes(), &wrong, start), Some(false));
    for bad in [
        doc.replace("trW1", "tbW1"),
        doc.replace("MIIBCg", "MIIBCA"),
        doc.replace("dir-identity-key\n", "dir-identity-key\ndir-identity-key\n"),
        doc.replace("2027-01-01", "2026-01-01"),
        doc.replace("2027-01-01", "2026-02-30"),
    ] {
        assert_eq!(check(&bad, start), None);
    }
    assert_eq!(check(&doc, "2027-01-01 00:00:00"), None);
    assert_eq!(check(&doc, "2025-12-31 23:59:59"), None);
}
