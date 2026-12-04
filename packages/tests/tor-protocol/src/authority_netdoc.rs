//! Strict offline subset of an isolated v3 authority key certificate.
//! https://spec.torproject.org/dir-spec/creating-key-certificates.html
//! Objects remain armored. DER, key sizes, fingerprints, dates and signatures
//! require separate semantic verification. No output confers authority.
#[derive(Debug)]
pub struct UntrustedCertificate<'a> {
    pub signed_bytes: &'a [u8],
    pub claimed_fingerprint: &'a str,
    pub published: &'a str,
    pub expires: &'a str,
    pub identity: &'a str,
    pub signing: &'a str,
    pub crosscert: &'a str,
    pub certification: &'a str,
}

fn line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (head, tail) = rest.split_once('\n')?;
    *rest = tail;
    Some(head)
}

// Retain original armor, including its newline. Only the documented labels
// are allowed. Validate base64 grouping and padding before accepting the span.
pub(super) fn object<'a>(rest: &mut &'a str, allowed: &[&str]) -> Option<&'a str> {
    let start = *rest;
    let label = line(rest)?
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?;
    if !allowed.contains(&label) {
        return None;
    }
    let mut previous = None;
    loop {
        let row = line(rest)?;
        if let Some(end) = row.strip_prefix("-----END ") {
            if end.strip_suffix("-----")? != label || previous.is_none() {
                return None;
            }
            return Some(&start[..start.len() - rest.len()]);
        }
        if previous.is_some_and(|p: &str| p.len() != 64 || p.ends_with('=')) {
            return None;
        }
        let alphabet = row.trim_end_matches('=');
        if alphabet.is_empty()
            || row.len() % 4 != 0
            || row.len() - alphabet.len() > 2
            || !alphabet
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        {
            return None;
        }
        previous = Some(row);
    }
}

pub(super) fn timestamp(s: &str) -> Option<&str> {
    let pattern = b"0000-00-00 00:00:00";
    (s.len() == pattern.len()
        && s.bytes().zip(pattern).all(|(b, &p)| {
            if p == b'0' {
                b.is_ascii_digit()
            } else {
                b == p
            }
        }))
    .then_some(s)
}

/// Local fixture policy accepts known keyword lines only, with single spaces
/// and canonical LF endings, in a document of at most 64 KiB.
pub fn parse(input: &[u8]) -> Option<UntrustedCertificate<'_>> {
    if input.len() > 65536 || input.contains(&0) || input.contains(&b'\r') {
        return None;
    }
    let mut rest = core::str::from_utf8(input).ok()?;
    if line(&mut rest)? != "dir-key-certificate-version 3" {
        return None;
    }
    let (mut fingerprint, mut published, mut expires) = (None, None, None);
    let (mut identity, mut signing, mut crosscert) = (None, None, None);
    let mut address_seen = false;
    loop {
        let item = line(&mut rest)?;
        let (name, args) = item.split_once(' ').unwrap_or((item, ""));
        match name {
            "fingerprint"
                if fingerprint.is_none()
                    && args.len() == 40
                    && args
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) =>
            {
                fingerprint = Some(args)
            }
            "dir-key-published" if published.is_none() => published = Some(timestamp(args)?),
            "dir-key-expires" if expires.is_none() => expires = Some(timestamp(args)?),
            "dir-address" if !address_seen => {
                args.parse::<std::net::SocketAddr>().ok()?;
                address_seen = true;
            }
            "dir-identity-key" if item == name && identity.is_none() => {
                identity = Some(object(&mut rest, &["RSA PUBLIC KEY"])?)
            }
            "dir-signing-key" if item == name && signing.is_none() => {
                signing = Some(object(&mut rest, &["RSA PUBLIC KEY"])?)
            }
            "dir-key-crosscert" if item == name && crosscert.is_none() => {
                crosscert = Some(object(&mut rest, &["ID SIGNATURE", "SIGNATURE"])?)
            }
            "dir-key-certification" if item == name => {
                let signed_bytes = &input[..input.len() - rest.len()];
                let certification = object(&mut rest, &["SIGNATURE"])?;
                if !rest.is_empty() {
                    return None;
                }
                return Some(UntrustedCertificate {
                    signed_bytes,
                    certification,
                    claimed_fingerprint: fingerprint?,
                    published: published?,
                    expires: expires?,
                    identity: identity?,
                    signing: signing?,
                    crosscert: crosscert?,
                });
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pem(label: &str, data: &str) -> String {
        format!("-----BEGIN {label}-----\n{data}\n-----END {label}-----\n")
    }
    pub(super) fn document() -> (String, String) {
        let prefix = format!(
            "dir-key-certificate-version 3\nfingerprint {}\ndir-signing-key\n{}dir-key-expires 2027-01-01 00:00:00\ndir-key-published 2026-01-01 00:00:00\ndir-identity-key\n{}dir-key-crosscert\n{}dir-key-certification\n",
            "A".repeat(40),
            pem("RSA PUBLIC KEY", "AQID"),
            pem("RSA PUBLIC KEY", "BAUG"),
            pem("ID SIGNATURE", "Bw==")
        );
        let full = prefix.clone() + &pem("SIGNATURE", "CA==");
        (prefix, full)
    }
    #[test]
    fn borrows_original_signed_prefix_and_distinct_objects() {
        let (prefix, doc) = document();
        let c = parse(doc.as_bytes()).unwrap();
        assert_eq!(c.signed_bytes, prefix.as_bytes());
        assert_eq!(c.signed_bytes.as_ptr(), doc.as_ptr());
        assert_eq!(c.identity, pem("RSA PUBLIC KEY", "BAUG"));
        assert_eq!(c.signing, pem("RSA PUBLIC KEY", "AQID"));
        assert!(parse(doc.replace("ID SIGNATURE", "SIGNATURE").as_bytes()).is_some());
    }
    #[test]
    fn rejects_ambiguous_boundaries() {
        let (_, doc) = document();
        for item in [
            "r relay",
            "directory-footer",
            "dir-key-certificate-version 3",
            "dir-key-certification",
            "dir-key-published 2026-01-01 00:00:00",
        ] {
            assert!(
                parse(
                    doc.replace("dir-identity-key\n", &format!("{item}\ndir-identity-key\n"))
                        .as_bytes()
                )
                .is_none()
            );
        }
        for bad in [
            doc.replace("dir-key-crosscert\n", ""),
            doc.replace("END ID SIGNATURE", "END SIGNATURE"),
            doc.replace("AQID", "A=ID"),
            doc.replace('\n', "\r\n"),
            format!("vote-status vote\n{doc}"),
            format!("{doc}directory-footer\n"),
            doc.repeat(300),
        ] {
            assert!(parse(bad.as_bytes()).is_none());
        }
    }
}

#[cfg(test)]
// Canonical UTC strings have chronological byte ordering after calendar checks.
pub(super) fn utc(s: &str) -> Option<&str> {
    timestamp(s)?;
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

#[cfg(test)]
pub(crate) mod key_pin;
