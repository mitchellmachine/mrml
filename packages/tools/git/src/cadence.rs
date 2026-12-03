//! Read-only verification of an owner-signed cadence record in the mailbox cover.
use mrml_crypto::{Sha256, ed25519_verify};
use mrml_git::ObjectId;
use mrml_runtime::{Text, mrml_format as f};

type Result<T> = core::result::Result<T, &'static str>;
const START: &str = "MRML cadence cover v1\n";
const END: &str = "End MRML cadence\n";
const MARK: &str = "MRML mailbox manifest v1\n";
pub const WARNING: &str = "No new verified commit from the author in the past 24 hours.";

pub fn split(mail: &str) -> Result<(Text, Option<&str>)> {
    let (header, rest) = mail.split_once("\n\n").ok_or("missing mailbox cover")?;
    let Some(block) = rest.strip_prefix(START) else {
        return Ok((Text::from(mail), None));
    };
    let (record, original) = block.split_once(END).ok_or("missing cadence terminator")?;
    if record.len() > 8192 || !original.starts_with(MARK) {
        return Err("invalid cadence cover");
    }
    Ok((f!("{header}\n\n{original}"), Some(record)))
}

fn hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid canonical digest or signature");
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "invalid hex")?;
    }
    Ok(out)
}
fn number(s: &str) -> Result<u64> {
    if s.is_empty() || s.len() > 1 && s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid canonical time or version");
    }
    s.parse().map_err(|_| "invalid time or version")
}
fn field<'a>(lines: &mut core::str::Lines<'a>, prefix: &str) -> Result<&'a str> {
    lines
        .next()
        .and_then(|s| s.strip_prefix(prefix))
        .ok_or("invalid cadence record field")
}

pub fn evaluate(
    record: &str,
    anchor: Option<&str>,
    owner: &[u8; 32],
    mail: &str,
    urls: [&str; 2],
    branch: &str,
    ids: &[ObjectId],
    now: Option<u64>,
    roots: [&[u8]; 3],
) -> Result<&'static str> {
    if record.contains('\r')
        || anchor.is_some_and(|a| a.contains('\r') || !a.ends_with('\n'))
        || !record.ends_with('\n')
    {
        return Err("noncanonical cadence encoding");
    }
    let (policy, rest) = record
        .split_once("policy-signature ")
        .ok_or("missing policy signature")?;
    let (sig, rest) = rest.split_once('\n').ok_or("missing publication")?;
    if !ed25519_verify(owner, policy.as_bytes(), &hex(sig)?) {
        return Err("invalid cadence policy signature");
    }
    let (publication, sig) = rest
        .split_once("publication-signature ")
        .ok_or("missing publication signature")?;
    if !ed25519_verify(
        owner,
        publication.as_bytes(),
        &hex(sig.strip_suffix('\n').ok_or("invalid signature line")?)?,
    ) {
        return Err("invalid publication signature");
    }
    let (pinned, floor) = if let Some(anchor) = anchor {
        let mut a = anchor.lines();
        if a.next() != Some("MRML independent cadence anchor v1") {
            return Err("invalid external anchor");
        }
        if hex::<32>(field(&mut a, "policy-sha256 ")?)? != Sha256::digest(policy.as_bytes())
            || hex::<32>(field(&mut a, "publication-sha256 ")?)?
                != Sha256::digest(publication.as_bytes())
        {
            return Err("rollback or mismatch with independently pinned records");
        }
        let pinned = number(field(&mut a, "policy-observed ")?)?;
        let floor = number(field(&mut a, "clock-floor ")?)?;
        if a.next().is_some() || pinned > floor {
            return Err("invalid external time baseline");
        }
        (pinned, floor)
    } else {
        (0, 0)
    };
    let mut p = policy.lines();
    if p.next() != Some("MRML cadence policy v1")
        || field(&mut p, "mirror-a ")? != urls[0]
        || field(&mut p, "mirror-b ")? != urls[1]
        || field(&mut p, "ref ")? != f!("refs/heads/{branch}").as_str()
    {
        return Err("cadence scope mismatch");
    }
    for (label, bytes) in ["commit-ssh-sha256 ", "commit-pq-sha256 ", "log-pq-sha256 "]
        .into_iter()
        .zip(roots)
    {
        if hex::<32>(field(&mut p, label)?)? != Sha256::digest(&bytes) {
            return Err("cadence signer scope mismatch");
        }
    }
    let version = number(field(&mut p, "version ")?)?;
    let baseline = field(&mut p, "activation-commit ")?;
    let activation = number(field(&mut p, "activation-utc ")?)?;
    let until = number(field(&mut p, "expires-utc ")?)?;
    if version == 0 || activation >= until || p.next() != Some("interval-seconds 86400") {
        return Err("invalid cadence schedule");
    }
    let mut except = false;
    let mut previous = activation;
    for line in p {
        let (start, end) = line
            .strip_prefix("exception ")
            .and_then(|s| s.split_once(' '))
            .ok_or("invalid exception")?;
        let start = number(start)?;
        let end = number(end)?;
        if start < previous || start < pinned || end <= start || end > until {
            return Err("retroactive or invalid exception");
        }
        except |= now.is_some_and(|t| start <= t && t < end);
        previous = end;
    }
    let mut r = publication.lines();
    if r.next() != Some("MRML daily publication v1")
        || hex::<32>(field(&mut r, "policy-sha256 ")?)? != Sha256::digest(policy.as_bytes())
        || hex::<32>(field(&mut r, "mailbox-sha256 ")?)? != Sha256::digest(mail.as_bytes())
    {
        return Err("publication binding mismatch");
    }
    let tip = ids.last().ok_or("empty verified history")?;
    if field(&mut r, "commit ")? != tip.to_hex().as_str()
        || !ids[..ids.len() - 1]
            .iter()
            .any(|id| id.to_hex().as_str() == baseline)
    {
        return Err("publication did not advance anchored history");
    }
    let issued = number(field(&mut r, "issued-utc ")?)?;
    let expires = number(field(&mut r, "expires-utc ")?)?;
    if r.next().is_some() || issued < activation || expires.checked_sub(issued) != Some(86400) {
        return Err("invalid signed publication window");
    }
    if anchor.is_none() {
        return Ok("freshness unknown: no independent baseline");
    }
    let Some(now) = now else {
        return Ok("freshness unknown: verifier UTC unavailable");
    };
    if now < floor || now < issued || now < pinned {
        return Ok("freshness unknown: clock reversal or future publication");
    }
    if now >= until {
        return Ok("freshness unknown: cadence policy expired");
    }
    if now >= expires {
        if except {
            Ok("freshness: within a pinned owner-signed exception")
        } else {
            Ok(WARNING)
        }
    } else {
        Ok("freshness: within signed 24-hour publication window")
    }
}
