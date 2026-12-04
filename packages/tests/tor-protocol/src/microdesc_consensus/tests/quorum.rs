//! Offline accounting only. The pin set and UTC clock are independent fixture
//! inputs. A production verifier would issue each verdict only after checking
//! its pinned identity key, current signing certificate and consensus signature.
//! https://spec.torproject.org/dir-spec/publishing-consensus.html
use super::{fixture, parse};
use mrml_crypto::Sha256;

#[derive(Clone, Copy)]
struct SyntheticVerdict {
    authority: [u8; 32],
    signed_digest: [u8; 32],
    valid: bool,
}

// Canonical UTC strings have chronological byte ordering after calendar checks.
fn utc(s: &str) -> Option<&str> {
    super::super::timestamp(s)?;
    let year: u32 = s[..4].parse().ok()?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match &s[5..7] {
        "02" => {
            if leap {
                29
            } else {
                28
            }
        }
        "04" | "06" | "09" | "11" => 30,
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => 31,
        _ => return None,
    };
    let day = s[8..10].parse::<u8>().ok()?;
    (year > 0
        && (1..=days).contains(&day)
        && &s[11..13] < "24"
        && &s[14..16] < "60"
        && &s[17..19] < "60")
        .then_some(s)
}

pub(super) fn live_window(prefix: &str, now: &str) -> Option<()> {
    let time = |field: &str| utc(prefix.lines().find_map(|row| row.strip_prefix(field))?);
    let start = time("valid-after ")?;
    let refresh = time("fresh-until ")?;
    let end = time("valid-until ")?;
    let now = utc(now)?;
    if !(start < refresh && refresh < end && start <= now && now < end) {
        return None;
    }
    Some(())
}

fn quorum(
    document: &[u8],
    pins: &[[u8; 32]],
    now: &str,
    verdicts: &[SyntheticVerdict],
) -> Option<()> {
    // Local bound matches the framing fixture. Reject ambiguous sets wholesale.
    if pins.is_empty()
        || pins.len() > super::super::MAX_SIGNATURES
        || verdicts.len() > pins.len()
        || pins.iter().enumerate().any(|(i, p)| pins[..i].contains(p))
    {
        return None;
    }
    let view = parse(document)?;
    let prefix = std::str::from_utf8(view.signed_bytes).ok()?;
    live_window(prefix, now)?;
    let digest = Sha256::digest(view.signed_bytes);
    let mut seen = [false; super::super::MAX_SIGNATURES];
    let mut count = 0;
    for v in verdicts {
        let i = pins.iter().position(|p| p == &v.authority)?;
        if std::mem::replace(&mut seen[i], true) || v.signed_digest != digest {
            return None;
        }
        count += usize::from(v.valid);
    }
    (count > pins.len() / 2).then_some(())
}

#[test]
fn counts_distinct_pins_on_one_signed_prefix() {
    let (body, sig) = fixture();
    let doc = body.clone() + &sig;
    let pins = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let digest = Sha256::digest(parse(doc.as_bytes()).unwrap().signed_bytes);
    let votes = pins.map(|authority| SyntheticVerdict {
        authority,
        signed_digest: digest,
        valid: true,
    });
    let now = "2026-01-01 00:00:00";
    let check = |votes: &[SyntheticVerdict]| quorum(doc.as_bytes(), &pins, now, votes);
    assert_eq!(check(&votes[..3]), Some(()));
    assert_eq!(check(&votes[..2]), None);
    assert_eq!(
        check(&[
            votes[0],
            votes[1],
            SyntheticVerdict {
                valid: false,
                ..votes[2]
            }
        ]),
        None
    );
    for extra in [
        votes[0],
        SyntheticVerdict {
            authority: [9; 32],
            ..votes[3]
        },
        SyntheticVerdict {
            signed_digest: Sha256::digest(
                parse(doc.replace("contact Example", "contact Other").as_bytes())
                    .unwrap()
                    .signed_bytes,
            ),
            ..votes[3]
        },
    ] {
        assert_eq!(check(&[votes[0], votes[1], votes[2], extra]), None);
    }
    assert_eq!(
        quorum(doc.as_bytes(), &[pins[0]; 3], now, &votes[..1]),
        None
    );
    assert_eq!(quorum(doc.as_bytes(), &[], now, &[]), None);
}

#[test]
fn window_comes_from_signed_bytes_and_uses_exclusive_expiry() {
    let (body, sig) = fixture();
    let doc = body + &sig;
    let decide = |doc: &str, now| {
        let pins = [[1; 32], [2; 32], [3; 32]];
        let digest = Sha256::digest(parse(doc.as_bytes()).unwrap().signed_bytes);
        let votes = pins.map(|authority| SyntheticVerdict {
            authority,
            signed_digest: digest,
            valid: true,
        });
        quorum(doc.as_bytes(), &pins, now, &votes)
    };
    for now in [
        "2025-12-31 23:59:59",
        "2026-01-01 02:00:00",
        "2026-01-01 02:00:01",
        "2026-02-30 01:00:00",
    ] {
        assert_eq!(decide(&doc, now), None);
    }
    assert_eq!(decide(&doc, "2026-01-01 01:59:59"), Some(()));
    assert_eq!(
        decide(&doc.replace("01:00:00", "02:00:00"), "2026-01-01 00:00:00"),
        None
    );
}
