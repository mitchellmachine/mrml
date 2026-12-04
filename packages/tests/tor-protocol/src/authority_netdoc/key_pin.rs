//! Local offline subset: PKCS#1 RSA-2048, full-width modulus, exponent 65537.
//! A match says only that the identity field contains the independently supplied key.
use super::{parse, utc};

const DER_LEN: usize = 270;

fn sextet(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

fn public_key(armor: &str) -> Option<[u8; DER_LEN]> {
    let body = armor
        .strip_prefix("-----BEGIN RSA PUBLIC KEY-----\n")?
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
                let value = sextet(c)?;
                word = (word << 6) | u32::from(value);
            }
            result
                .get_mut(offset..offset + 3)?
                .copy_from_slice(&word.to_be_bytes()[1..]);
            offset += 3;
        }
    }
    // For this width and exponent all tags, lengths and the sign octet are fixed.
    (offset == DER_LEN
        && result[..9] == [0x30, 0x82, 1, 10, 2, 0x82, 1, 1, 0]
        && result[9] & 0x80 != 0
        && result[264] & 1 == 1
        && result[265..] == [2, 3, 1, 0, 1])
    .then_some(result)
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
    let wrap = |s: &str| {
        s.as_bytes()
            .chunks(64)
            .map(|row| std::str::from_utf8(row).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let doc = super::tests::document()
        .1
        .replace("BAUG", &wrap(encoded))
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

// Only the verifier inputs are prepared. The fingerprint and both signatures remain unchecked.
struct UnverifiedBinding<'a> {
    certificate: super::UntrustedCertificate<'a>,
    identity_der: [u8; DER_LEN],
    signing_der: [u8; DER_LEN],
    identity_signature: [u8; 256],
    signing_cross_signature: [u8; 256],
}

// The enclosing parser checks both armor labels. This local profile accepts
// exactly one full-width RSA-2048 signature with canonical base64 padding.
pub(crate) fn signature(armor: &str) -> Option<[u8; 256]> {
    let (_, rest) = armor.split_once('\n')?;
    let (body, _) = rest.split_once("-----END ")?;
    let mut out = [0; 256];
    let mut count = 0;
    let mut lines = body.lines().peekable();
    while let Some(line) = lines.next() {
        let last = lines.peek().is_none();
        if line.len() != if last { 24 } else { 64 } {
            return None;
        }
        for group in line.as_bytes().chunks_exact(4) {
            let high = sextet(group[0])?;
            let low = sextet(group[1])?;
            *out.get_mut(count)? = (high << 2) | (low >> 4);
            count += 1;
            if count == out.len() {
                if low & 15 != 0 || &group[2..] != b"==" {
                    return None;
                }
            } else {
                let third = sextet(group[2])?;
                let fourth = sextet(group[3])?;
                out.get_mut(count..count + 2)?
                    .copy_from_slice(&[(low << 4) | (third >> 2), (third << 6) | fourth]);
                count += 2;
            }
        }
    }
    (count == out.len()).then_some(out)
}

fn prepare<'a>(
    document: &'a [u8],
    pin: &[u8; DER_LEN],
    now: Option<&str>,
) -> Option<UnverifiedBinding<'a>> {
    let certificate = parse(document)?;
    let identity_der = public_key(certificate.identity)?;
    let signing_der = public_key(certificate.signing)?;
    let now = utc(now?)?;
    if &identity_der != pin
        || identity_der == signing_der
        || !(utc(certificate.published)? <= now && now < utc(certificate.expires)?)
    {
        return None;
    }
    Some(UnverifiedBinding {
        identity_signature: signature(certificate.certification)?,
        signing_cross_signature: signature(certificate.crosscert)?,
        certificate,
        identity_der,
        signing_der,
    })
}

fn sha1(bytes: &[u8]) -> [u8; 20] {
    let mut h = crate::tor_sha1::Sha1::new();
    h.update(bytes);
    h.finalize()
}
pub(crate) fn fingerprint(der: &[u8]) -> String {
    sha1(der).iter().map(|b| format!("{b:02X}")).collect()
}
pub(crate) fn certified_modulus(
    document: &[u8],
    pin: &[u8; DER_LEN],
    now: Option<&str>,
) -> Option<[u8; 256]> {
    let b = prepare(document, pin, now)?;
    let identity_hash = sha1(pin);
    let fingerprint: String = identity_hash.iter().map(|b| format!("{b:02X}")).collect();
    let signing = b.signing_der[9..265].try_into().ok()?;
    (fingerprint == b.certificate.claimed_fingerprint
        && mrml_crypto::verify_authority_pair(
            b.identity_der[9..265].try_into().ok()?,
            &signing,
            &sha1(b.certificate.signed_bytes),
            &identity_hash,
            &b.identity_signature,
            &b.signing_cross_signature,
        ))
    .then_some(signing)
}
#[test]
fn prepares_both_signature_inputs_from_one_pinned_document() {
    const DOC: &str = "dir-key-certificate-version 3
fingerprint E97B2726D611F9F6669A035BE4BBE4F79E1CF33E
dir-key-published 2026-01-01 00:00:00
dir-key-expires 2027-01-01 00:00:00
dir-identity-key
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEA6akZSgdLkXH66cwLGjtWL37p96j6HiuSuZETMS6KbM2MXafhwaXl
CJttd4dyv8BsSTRYvGSh/KXkqrziEJ36lRqTuF4t8jSfbUR+aVcJAKsTtwRcesKr
k8g7+Mo4voEO5xPaFp+KCEtdQW2wvNnaZyI0MZREWtUVEz5MPirCqebvjGW1pqZd
5CN04/CkvftrrEvBeulpToAtODKcQlm6MeD7WZV+ctM9o4JoMw1ZTaVWABN8jrZl
4N7DB0i2+GCKavT8SiZQPoJvkIAuWYZAi53/DfP5mbrPDHcWbxLDPA7s33EFKSOC
S2J0tTqG0Vy1AFmZV21eJHJo8PEvQVAxmQIDAQAB
-----END RSA PUBLIC KEY-----
dir-signing-key
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAnK5U11M/2d9lj5i1B/LKd7PQVOpeIYGnHhD0UGfdxafX2ZxqWZOV
aa3U4+JpOXMTIGwaJcoHt9UbpmbOHd52Qf0cleH8wgfmpUbELCc4nqtfif1HvvUx
wEyzpLgiQ35ZLv8+inYVnsB4bC8NHCyUkiyAXwnMSOBK82U6NGpn5QKrOvGi39jX
1g6dbdz5FaPEw6h6VQ73h7I4XqmiIHdbPHZ/YPHLuOQyOc4j4vQNxcYFPfdAHMoP
MLAhM8jP8xHefpBHABBYk20QjDx/Z35AXubEJj3oH7mPocPRnCyt1sSKN/8BhVGi
4VXNiybbMK/0rR5CPYT412JUHKVvjVM2cQIDAQAB
-----END RSA PUBLIC KEY-----
dir-key-crosscert
-----BEGIN ID SIGNATURE-----
CNo9wF1cND+I8uL/RCZgEW2DnK1N8wwvaTDWfLdy4qUPUUXpsJOR1rxTfEKgSEyX
5tMEwMsIIjx8iVuoZsm2jI/oEhuJ5gGA8jLmpddnG05b16Kf3KOFtR2JesybEiz+
FcKayzGPsxX60tt5gv8FrUKCxG1DQS1XPGkFXJKkJqUHsmrwSAzBs/0VCh+ckf2k
81tiwRuSfqe9R+Ont8ngXvK0kRXdpVbniiHJY3QVD+orByzPAuWeCkeMsr5JKjF3
efIsYDuv6ZoTrO8e75q54HDBkGGWny2GR59c5NkIr6J/1whKxz4agAkEuVtxXhgQ
X6VjSZX/K/jQu4lM7StKmQ==
-----END ID SIGNATURE-----
dir-key-certification
-----BEGIN SIGNATURE-----
GNPzAw4IOFAYK9Dvch8HPyIxC8f5uEfdolqEGcTAVMmV1f8rJDA9GjqlIJa4k5zV
05KJOB/YjWUug/2x+4iheywD5/tgosTpztDdNGHLO+hOkP6YOIAHWQ9MQf5SO9i6
fOMw1w735o5c+s/0n5Hrryf8Yynfmv751opwzQOpiHYpEnfarqR2goZBOKz6FOl6
WpHmwqACrILUGWmMpH1BxXO7upg0JZMNQi9srDkgkPLLENGXqDfd7DqP0kHd7FLB
wX7IJmfATuKWkKpEihs0mTRxvwXGHsXzZZXcTT7Sx8Lmbrj3lyBkWEuq1vFahvOz
SZSB5mI+tWeXXarDwixiuA==
-----END SIGNATURE-----
";
    const PIN: &str = "3082010A0282010100E9A9194A074B9171FAE9CC0B1A3B562F7EE9F7A8FA1E2B92B99113312E8A6CCD8C5DA7E1C1A5E5089B6D778772BFC06C493458BC64A1FCA5E4AABCE2109DFA951A93B85E2DF2349F6D447E69570900AB13B7045C7AC2AB93C83BF8CA38BE810EE713DA169F8A084B5D416DB0BCD9DA6722343194445AD515133E4C3E2AC2A9E6EF8C65B5A6A65DE42374E3F0A4BDFB6BAC4BC17AE9694E802D38329C4259BA31E0FB59957E72D33DA38268330D594DA55600137C8EB665E0DEC30748B6F8608A6AF4FC4A26503E826F90802E5986408B9DFF0DF3F999BACF0C77166F12C33C0EECDF71052923824B6274B53A86D15CB5005999576D5E247268F0F12F415031990203010001";
    let pin = std::array::from_fn(|i| u8::from_str_radix(&PIN[i * 2..i * 2 + 2], 16).unwrap());
    let now = Some("2026-01-01 00:00:00");
    let view = prepare(DOC.as_bytes(), &pin, now).unwrap();
    assert!(certified_modulus(DOC.as_bytes(), &pin, now).is_some());
    assert!(certified_modulus(DOC.as_bytes(), &view.signing_der, now).is_none());
    assert!(certified_modulus(DOC.as_bytes(), &pin, Some("2027-01-01 00:00:00")).is_none());
    assert!(
        certified_modulus(
            DOC.replace("2027-01-01", "2028-01-01").as_bytes(),
            &pin,
            now
        )
        .is_none()
    );
    assert!(certified_modulus(DOC.replace("CNo9", "DNo9").as_bytes(), &pin, now).is_none());
    assert_eq!(view.identity_der, pin);
    assert_ne!(view.signing_der, pin);
    assert_eq!(view.certificate.signed_bytes.as_ptr(), DOC.as_ptr());
    assert_eq!(
        view.certificate.signed_bytes.len(),
        DOC.rfind("-----BEGIN SIGNATURE-----").unwrap()
    );
    assert_eq!(view.certificate.published, now.unwrap());
    assert_eq!(view.certificate.expires, "2027-01-01 00:00:00");
    assert_eq!(
        mrml_crypto::Sha256::digest(&view.signing_cross_signature),
        [
            62, 56, 96, 162, 124, 88, 36, 108, 29, 237, 76, 161, 91, 202, 0, 40, 158, 242, 79, 67,
            111, 88, 79, 148, 81, 116, 105, 155, 158, 86, 233, 140
        ]
    );
    assert_eq!(
        mrml_crypto::Sha256::digest(&view.identity_signature),
        [
            13, 123, 218, 197, 225, 102, 18, 68, 234, 15, 159, 143, 77, 65, 71, 244, 91, 252, 67,
            248, 11, 144, 126, 250, 141, 198, 44, 14, 157, 223, 181, 199
        ]
    );
    assert!(prepare(DOC.as_bytes(), &view.signing_der, now).is_none());
    assert!(prepare(DOC.as_bytes(), &pin, None).is_none());
    let marker = DOC.rfind("==").unwrap();
    let mut altered = DOC.to_owned();
    altered.replace_range(marker - 1..marker, "B"); // nonzero unused bits
    assert!(prepare(altered.as_bytes(), &pin, now).is_none());
}
