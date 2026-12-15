//! Test-only comparison for an already requested legacy router identity.
//! Method 37 fixture subset, with no TAP key object or optional items.
//! https://spec.torproject.org/dir-spec/computing-microdescriptors.html
//! https://spec.torproject.org/dir-spec/computing-consensus.html
use super::super::base64_id;
use super::{fixture, parse, quorum::live_window};
use mrml_crypto::Sha256;

fn decode_digest(value: &str) -> Option<[u8; 32]> {
    if !base64_id(value, 32) {
        return None;
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [0u8; 32];
    let mut bits = 0;
    let mut buffer = 0u16;
    let mut index = 0;
    for ch in value.bytes() {
        buffer = (buffer << 6) | alphabet.iter().position(|&b| b == ch)? as u16;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[index] = (buffer >> bits) as u8;
            index += 1;
        }
    }
    Some(out)
}

fn matches_request(
    doc: &[u8],
    requested_prefix: [u8; 32],
    legacy_id: &str,
    now: &str,
    descriptor: &[u8],
) -> Option<()> {
    if descriptor.len() > 4096 || !base64_id(legacy_id, 20) {
        return None;
    }
    let view = parse(doc)?;
    if Sha256::digest(view.signed_bytes) != requested_prefix {
        return None;
    }
    let prefix = std::str::from_utf8(view.signed_bytes).ok()?;
    live_window(prefix, now)?;
    if !prefix.lines().any(|line| line == "consensus-method 37") {
        return None;
    }
    let mut expected = None;
    let mut lines = prefix.lines();
    while let Some(line) = lines.next() {
        if let Some(router) = line.strip_prefix("r ") {
            let digest = lines.next()?.strip_prefix("m ")?;
            if router.split(' ').nth(1)? == legacy_id {
                if expected.is_some() {
                    return None;
                }
                expected = Some(decode_digest(digest)?);
            }
        }
    }
    let text = std::str::from_utf8(descriptor).ok()?.strip_suffix('\n')?;
    let mut items = text.split('\n');
    if items.next()? != "onion-key"
        || !base64_id(items.next()?.strip_prefix("ntor-onion-key ")?, 32)
        || !base64_id(items.next()?.strip_prefix("id ed25519 ")?, 32)
        || items.next().is_some()
    {
        return None;
    }
    (expected? == Sha256::digest(descriptor)).then_some(())
}

#[test]
fn exact_descriptor_for_unique_current_entry() {
    let (body, sig) = fixture();
    let id = "A".repeat(27);
    let hash = "qtxgF/uSsz/1iaMccnuDNf7T4fifV4BwiALdhBX7Nh8";
    let doc = body
        .replace("method 30", "method 37")
        .replace(&format!("m {}", "A".repeat(43)), &format!("m {hash}"))
        + &sig;
    let descriptor = format!(
        "onion-key\nntor-onion-key {}\nid ed25519 {}A\n",
        "A".repeat(43),
        "B".repeat(42)
    );
    let revision = |d: &str| Sha256::digest(parse(d.as_bytes()).unwrap().signed_bytes);
    let now = "2026-01-01 01:00:00";
    let check =
        |d: &str, selected, t, bytes: &[u8]| matches_request(d.as_bytes(), selected, &id, t, bytes);
    let original = revision(&doc);
    assert_eq!(check(&doc, original, now, descriptor.as_bytes()), Some(()));
    assert_eq!(
        check(&doc, original, now, descriptor.replace('B', "C").as_bytes()),
        None
    );
    let newer = doc.replace("contact Example", "contact Other");
    assert_eq!(check(&newer, original, now, descriptor.as_bytes()), None);
    assert_eq!(
        check(&doc, original, "2026-01-01 02:00:00", descriptor.as_bytes()),
        None
    );
    let router = doc
        .split_once("\nr ")
        .unwrap()
        .1
        .split_once("directory-footer")
        .unwrap()
        .0;
    let duplicate = doc.replace("directory-footer", &format!("r {router}directory-footer"));
    assert_eq!(
        check(&duplicate, revision(&duplicate), now, descriptor.as_bytes()),
        None
    );
    // Even a matching m digest cannot make this truncated descriptor well formed.
    let bad = b"onion-key\n";
    let malformed = doc.replace(hash, "BAD_HASH");
    assert_eq!(check(&malformed, original, now, bad), None);
    let matching_bad = doc.replace(hash, "mwY2Pu47Jw7bFBGM8Ya20J/F+wtTgefqVn8JuhfzLxs");
    assert_eq!(
        check(&matching_bad, revision(&matching_bad), now, bad),
        None
    );
}

#[test]
fn matches_second_relay_during_consensus_refresh_window() {
    let (body, signature) = fixture();
    let legacy_id = "AQEBAQEBAQEBAQEBAQEBAQEBAQE";
    let descriptor = concat!(
        "onion-key\n",
        "ntor-onion-key BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\n",
        "id ed25519 FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU\n",
    );
    let digest = "8yi0acLBpJAqJkM6w9wVdBySC4N7KQFAmC8N/KrmF+o";
    let first_digest = "qtxgF/uSsz/1iaMccnuDNf7T4fifV4BwiALdhBX7Nh8";
    let second_relay = format!(
        "r Second {legacy_id} 2026-01-01 00:00:00 192.0.2.3 443 0\nm {digest}\ns Running\n"
    );
    let doc = body
        .replace("method 30", "method 37")
        .replace(
            &format!("m {}", "A".repeat(43)),
            &format!("m {first_digest}"),
        )
        .replace(
            "directory-footer\n",
            &format!("{second_relay}directory-footer\n"),
        )
        + &signature;
    let selected = Sha256::digest(parse(doc.as_bytes()).unwrap().signed_bytes);

    // The consensus is due for refresh and the selected descriptor is still current.
    let matched: Option<()> = matches_request(
        doc.as_bytes(),
        selected,
        legacy_id,
        "2026-01-01 01:30:00",
        descriptor.as_bytes(),
    );
    assert_eq!(matched, Some(()));
}
