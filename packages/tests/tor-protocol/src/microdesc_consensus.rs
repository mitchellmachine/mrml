//! Offline canonical subset of v3 microdescriptor consensus framing.
//! https://spec.torproject.org/dir-spec/consensus-formats.html
//! Only the explicit fields below are supported. No authority, freshness,
//! relay eligibility or signature verification is implied.
use super::authority_netdoc::{object, timestamp, utc};

const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
const MAX_LINE: usize = 8192;
const MAX_SIGNATURES: usize = 64;

pub struct UntrustedConsensus<'a> {
    pub signed_bytes: &'a [u8],
    pub signature_section: &'a [u8],
    valid_after: &'a str,
    fresh_until: &'a str,
    valid_until: &'a str,
}

/// Relative position within the document's advertised schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertisedSchedule {
    ClockUnavailable,
    NotYetValid,
    Fresh,
    RefreshDue,
    Expired,
}

impl UntrustedConsensus<'_> {
    /// Compare the advertised dates against caller-supplied canonical UTC.
    ///
    /// Without a supplied clock the result is `ClockUnavailable`. Invalid dates,
    /// unordered boundaries, or an invalid supplied clock return `None`.
    /// This only reports dates from the document. Authenticity and relay
    /// selection require separate evidence.
    pub fn advertised_schedule(&self, now: Option<&str>) -> Option<AdvertisedSchedule> {
        let valid_after = utc(self.valid_after)?;
        let fresh_until = utc(self.fresh_until)?;
        let valid_until = utc(self.valid_until)?;
        if !(valid_after < fresh_until && fresh_until < valid_until) {
            return None;
        }
        let Some(now) = now else {
            return Some(AdvertisedSchedule::ClockUnavailable);
        };
        let now = utc(now)?;
        Some(if now < valid_after {
            AdvertisedSchedule::NotYetValid
        } else if now < fresh_until {
            AdvertisedSchedule::Fresh
        } else if now < valid_until {
            AdvertisedSchedule::RefreshDue
        } else {
            AdvertisedSchedule::Expired
        })
    }
}

fn take<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (row, tail) = rest.split_once('\n')?;
    *rest = tail;
    Some(row)
}

fn field<'a>(rest: &mut &'a str, name: &str) -> Option<&'a str> {
    let (key, value) = take(rest)?.split_once(' ')?;
    (key == name && !value.is_empty()).then_some(value)
}

fn hex_id(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn base64_id(s: &str, bytes: usize) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    s.len() == (bytes * 8).div_ceil(6)
        && s.bytes().all(|b| ALPHABET.contains(&b))
        && ALPHABET
            .iter()
            .position(|b| Some(b) == s.as_bytes().last())
            .is_some_and(|i| i & 3 == 0) // Both supported widths have two unused low bits.
}

fn nickname(s: &str) -> bool {
    (1..=19).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn authority(rest: &mut &str) -> Option<()> {
    let mut args = field(rest, "dir-source")?.split(' ');
    if !nickname(args.next()?) || !hex_id(args.next()?) {
        return None;
    }
    args.next()?; // Untrusted hostname; never resolved.
    args.next()?.parse::<std::net::Ipv4Addr>().ok()?;
    args.next()?.parse::<u16>().ok()?;
    args.next()?.parse::<u16>().ok()?;
    if args.next().is_some() {
        return None;
    }
    field(rest, "contact")?;
    hex_id(field(rest, "vote-digest")?).then_some(())
}

fn router(rest: &mut &str) -> Option<()> {
    let row = field(rest, "r")?;
    let mut args = row.split(' ');
    if !nickname(args.next()?) || !base64_id(args.next()?, 20) {
        return None;
    }
    let date = args.next()?;
    let time = args.next()?;
    timestamp(&format!("{date} {time}"))?;
    args.next()?.parse::<std::net::Ipv4Addr>().ok()?;
    args.next()?.parse::<u16>().ok()?;
    args.next()?.parse::<u16>().ok()?;
    if args.next().is_some() || !base64_id(field(rest, "m")?, 32) {
        return None;
    }
    field(rest, "s")?;
    Some(())
}

/// Local limits bound total input, each line and the number of signatures.
/// Returns slices of the supplied bytes without newline normalization.
pub fn parse(input: &[u8]) -> Option<UntrustedConsensus<'_>> {
    if input.len() > MAX_DOCUMENT || !input.ends_with(b"\n") {
        return None;
    }
    let doc = core::str::from_utf8(input).ok()?;
    for line in doc.split_terminator('\n') {
        if line.is_empty()
            || line.len() > MAX_LINE
            || line.ends_with(' ')
            || line.starts_with(' ')
            || line.contains("  ")
            || !line.bytes().all(|b| (32..=126).contains(&b))
        {
            return None;
        }
    }
    let mut rest = doc;
    if take(&mut rest)? != "network-status-version 3 microdesc"
        || take(&mut rest)? != "vote-status consensus"
    {
        return None;
    }
    if field(&mut rest, "consensus-method")?.parse::<u32>().ok()? < 9 {
        return None;
    }
    let valid_after = timestamp(field(&mut rest, "valid-after")?)?;
    let fresh_until = timestamp(field(&mut rest, "fresh-until")?)?;
    let valid_until = timestamp(field(&mut rest, "valid-until")?)?;
    let (v, d) = field(&mut rest, "voting-delay")?.split_once(' ')?;
    v.parse::<u32>().ok()?;
    d.parse::<u32>().ok()?;
    field(&mut rest, "known-flags")?;
    authority(&mut rest)?;
    while rest.starts_with("dir-source ") {
        authority(&mut rest)?;
    }
    while rest.starts_with("r ") {
        router(&mut rest)?;
    }
    if take(&mut rest)? != "directory-footer" {
        return None;
    }
    if rest.starts_with("bandwidth-weights ") {
        field(&mut rest, "bandwidth-weights")?;
    }
    let start = input.len() - rest.len();
    let mut count = 0;
    while !rest.is_empty() {
        count += 1;
        if count > MAX_SIGNATURES {
            return None;
        }
        let mut args = field(&mut rest, "directory-signature")?.split(' ');
        if args.next()? != "sha256"
            || !hex_id(args.next()?)
            || !hex_id(args.next()?)
            || args.next().is_some()
        {
            return None;
        }
        object(&mut rest, &["SIGNATURE"])?;
    }
    if count == 0 {
        return None;
    }
    Some(UntrustedConsensus {
        signed_bytes: &input[..start + "directory-signature ".len()],
        signature_section: &input[start..],
        valid_after,
        fresh_until,
        valid_until,
    })
}

#[cfg(test)]
mod tests {
    mod descriptor;
    mod quorum;
    use super::*;
    fn fixture() -> (String, String) {
        let id = "A".repeat(40);
        let body = format!(
            "network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 30\nvalid-after 2026-01-01 00:00:00\nfresh-until 2026-01-01 01:00:00\nvalid-until 2026-01-01 02:00:00\nvoting-delay 300 300\nknown-flags Running\ndir-source Example {id} example.invalid 192.0.2.1 80 443\ncontact Example\nvote-digest {id}\nr Test {} 2026-01-01 00:00:00 192.0.2.2 443 0\nm {}\ns Running\ndirectory-footer\n",
            "A".repeat(27),
            "A".repeat(43)
        );
        (
            body,
            format!(
                "directory-signature sha256 {id} {id}\n-----BEGIN SIGNATURE-----\nAQID\n-----END SIGNATURE-----\n"
            ),
        )
    }
    #[test]
    fn exact_first_signature_boundary() {
        let (body, sig) = fixture();
        let doc = format!("{body}{sig}{sig}");
        let view = parse(doc.as_bytes()).unwrap();
        assert_eq!(
            view.signed_bytes,
            format!("{body}directory-signature ").as_bytes()
        );
        assert_eq!(view.signature_section, sig.repeat(2).as_bytes());
        assert_eq!(view.signed_bytes.as_ptr(), doc.as_ptr());
    }
    #[test]
    fn reports_advertised_schedule_without_assuming_a_clock() {
        use AdvertisedSchedule::*;

        let (body, sig) = fixture();
        let doc = body + &sig;
        let view = parse(doc.as_bytes()).unwrap();
        for (now, expected) in [
            (None, ClockUnavailable),
            (Some("2025-12-31 23:59:59"), NotYetValid),
            (Some("2026-01-01 00:00:00"), Fresh),
            (Some("2026-01-01 00:59:59"), Fresh),
            (Some("2026-01-01 01:00:00"), RefreshDue),
            (Some("2026-01-01 01:59:59"), RefreshDue),
            (Some("2026-01-01 02:00:00"), Expired),
        ] {
            assert_eq!(view.advertised_schedule(now), Some(expected));
        }
    }

    #[test]
    fn malformed_or_unbounded_document_refused() {
        let (body, sig) = fixture();
        let doc = format!("{body}{sig}");
        for bad in [
            doc.replace("microdesc", "ns"),
            doc.replace("status consensus", "status vote"),
            doc.replace("\nm ", "\nm ="),
            doc.replace("directory-footer\n", ""),
            doc.replace("sha256", "sha1"),
            doc.replace("END SIGNATURE", "END OTHER"),
            doc.replace(
                "contact Example",
                &format!("contact {}", "x".repeat(MAX_LINE)),
            ),
            doc.replace('\n', "\r\n"),
            format!("{doc}junk\n"),
            body.clone(),
            format!("{body}{}", sig.repeat(MAX_SIGNATURES + 1)),
        ] {
            assert!(parse(bad.as_bytes()).is_none());
        }
        assert!(parse(&vec![b'x'; MAX_DOCUMENT + 1]).is_none());
    }
}
