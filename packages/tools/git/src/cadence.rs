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

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_crypto::{ed25519_public, ed25519_sign};

    fn encoded(bytes: &[u8]) -> Text {
        let mut out = Text::new();
        for b in bytes {
            out.push_str(&f!("{b:02x}"));
        }
        out
    }

    // This fixture receives the previously accepted digest independently of the import.
    // A production reader needs rollback-resistant storage to recover that digest.
    fn anchor_digest(anchor: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"MRML verifier retained cadence anchor v1\0");
        hash.update(anchor.as_bytes());
        hash.finalize()
    }

    fn check_reopened_anchor(accepted: Option<[u8; 32]>, imported: &str) -> Result<&str> {
        if imported.len() > 2048 || accepted != Some(anchor_digest(imported)) {
            return Err("missing or mismatched retained cadence anchor");
        }
        Ok(imported)
    }

    #[test]
    fn maintenance_window_requires_current_pinned_policy_and_repository() {
        let seed = [37; 32];
        let owner = ed25519_public(&seed);
        let urls = ["fixture-a", "fixture-b"];
        let roots: [&[u8]; 3] = [b"ssh", b"pq", b"log"];
        let digest = |s: &[u8]| encoded(&Sha256::digest(s));
        for ids in [
            [ObjectId::Sha1([1; 20]), ObjectId::Sha1([2; 20])],
            [ObjectId::Sha256([1; 32]), ObjectId::Sha256([2; 32])],
        ] {
            let records = |version: u64, windows: &str| {
                let policy = f!(
                    "MRML cadence policy v1\nmirror-a fixture-a\nmirror-b fixture-b\nref refs/heads/main\ncommit-ssh-sha256 {}\ncommit-pq-sha256 {}\nlog-pq-sha256 {}\nversion {version}\nactivation-commit {}\nactivation-utc 1\nexpires-utc 99999\ninterval-seconds 86400\n{windows}",
                    digest(roots[0]),
                    digest(roots[1]),
                    digest(roots[2]),
                    ids[0].to_hex()
                );
                let pin = digest(policy.as_bytes());
                let publication = f!(
                    "MRML daily publication v1\npolicy-sha256 {pin}\nmailbox-sha256 {}\ncommit {}\nissued-utc 10\nexpires-utc 86410\n",
                    digest(b"fixture"),
                    ids[1].to_hex()
                );
                let anchor = f!(
                    "MRML independent cadence anchor v1\npolicy-sha256 {pin}\npublication-sha256 {}\npolicy-observed 2\nclock-floor 10\n",
                    digest(publication.as_bytes())
                );
                let record = f!(
                    "{policy}policy-signature {}\n{publication}publication-signature {}\n",
                    encoded(&ed25519_sign(&seed, policy.as_bytes())),
                    encoded(&ed25519_sign(&seed, publication.as_bytes()))
                );
                (record, anchor)
            };
            let (old, old_pin) = records(1, "exception 86500 86600\n");
            let (new, new_pin) = records(2, "");
            let check = |record: &str, pin: &str, peers, now| {
                evaluate(
                    record,
                    Some(pin),
                    &owner,
                    "fixture",
                    peers,
                    "main",
                    &ids,
                    Some(now),
                    roots,
                )
            };
            assert_eq!(
                check(&old, &old_pin, urls, 86500),
                Ok("freshness: within a pinned owner-signed exception")
            );
            assert_eq!(check(&old, &old_pin, urls, 86600), Ok(WARNING));
            assert_eq!(
                check(&old, &old_pin, ["other", urls[1]], 86500),
                Err("cadence scope mismatch")
            );
            // A replacement record and its own matching anchor can pass ordinary
            // signature checks. Compare the import to the independent pin first.
            let retained = Some(anchor_digest(&new_pin));
            let reopened = check_reopened_anchor(retained, &new_pin).unwrap();
            assert_eq!(check(&new, reopened, urls, 86500), Ok(WARNING));
            assert!(check_reopened_anchor(retained, &old_pin).is_err());
            let prefix = new_pin.as_str().strip_suffix("clock-floor 10\n").unwrap();
            assert!(check_reopened_anchor(retained, &f!("{prefix}clock-floor 9\n")).is_err());
            assert!(check_reopened_anchor(None, &old_pin).is_err());
            assert_eq!(check(&new, &new_pin, urls, 86500), Ok(WARNING));
            assert_eq!(
                check(&old, &new_pin, urls, 86500),
                Err("rollback or mismatch with independently pinned records")
            );
        }
    }

    #[test]
    fn protected_checkpoint_consumer_requires_exact_scoped_predecessor() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Scope {
            mirrors: [&'static str; 2],
            git_ref: &'static str,
            // Independently selected cadence owner and commit/log signer roots.
            pins: [[u8; 32]; 4],
        }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Record {
            scope: Scope,
            clock_floor: u64,
            generation: u64,
            digest: [u8; 32],
        }
        impl Scope {
            fn commitment(self) -> [u8; 32] {
                let mut hash = Sha256::new();
                hash.update(b"MRML cadence checkpoint scope v1\0");
                for field in [self.mirrors[0], self.mirrors[1], self.git_ref] {
                    hash.update(&(field.len() as u64).to_be_bytes());
                    hash.update(field.as_bytes());
                }
                for pin in self.pins {
                    hash.update(&pin);
                }
                hash.finalize()
            }
        }
        impl Record {
            fn encode(self) -> [u8; 88] {
                let mut wire = [0; 88];
                wire[..8].copy_from_slice(b"MRCAD001");
                wire[8..40].copy_from_slice(&self.scope.commitment());
                wire[40..48].copy_from_slice(&self.generation.to_be_bytes());
                wire[48..80].copy_from_slice(&self.digest);
                wire[80..].copy_from_slice(&self.clock_floor.to_be_bytes());
                wire
            }
            fn decode(bytes: &[u8], scope: Scope) -> Option<Self> {
                let wire: &[u8; 88] = bytes.try_into().ok()?;
                if &wire[..8] != b"MRCAD001" || wire[8..40] != scope.commitment() {
                    return None;
                }
                Some(Self {
                    scope,
                    generation: u64::from_be_bytes(wire[40..48].try_into().ok()?),
                    digest: wire[48..80].try_into().ok()?,
                    clock_floor: u64::from_be_bytes(wire[80..].try_into().ok()?),
                })
            }
        }
        #[derive(Debug, PartialEq, Eq)]
        enum Outcome {
            Advanced,
            Conflict,
            FreshnessUnknown,
        }

        // Inert model of a serialized authenticated compare-and-store. Err models
        // a provider unable to authenticate recovery; None models an absent record.
        type FixtureStore = core::result::Result<Option<[u8; 88]>, ()>;
        fn advance(
            store: &mut FixtureStore,
            expected: Record,
            verified_scope: Scope,
            verified_digest: [u8; 32],
        ) -> Outcome {
            let Ok(Some(current)) = store else {
                return Outcome::FreshnessUnknown;
            };
            if Record::decode(current, verified_scope) != Some(expected) {
                return Outcome::Conflict;
            }
            let Some(generation) = expected.generation.checked_add(1) else {
                return Outcome::Conflict;
            };
            *current = Record {
                generation,
                digest: verified_digest,
                scope: verified_scope,
                clock_floor: expected.clock_floor,
            }
            .encode();
            Outcome::Advanced
        }
        let scope = Scope {
            mirrors: ["fixture-a", "fixture-b"],
            git_ref: "refs/heads/main",
            pins: [[1; 32], [2; 32], [3; 32], [4; 32]],
        };
        let initial = Record {
            scope,
            clock_floor: 86410,
            generation: 7,
            digest: anchor_digest("initial"),
        };
        let wire = initial.encode();
        assert_eq!(Record::decode(&wire, scope), Some(initial));
        assert_eq!(Record::decode(&wire, scope).unwrap().encode(), wire);
        for end in 0..wire.len() {
            assert!(Record::decode(&wire[..end], scope).is_none());
        }
        assert!(Record::decode(&[0; 89], scope).is_none());
        let mut unsupported = wire;
        unsupported[7] = b'2';
        assert!(Record::decode(&unsupported, scope).is_none());
        let next = anchor_digest("successor");
        let mut store = Ok(Some(initial.encode()));
        for foreign in [
            Scope {
                mirrors: ["fixture-b", "fixture-a"],
                ..scope
            },
            Scope {
                git_ref: "refs/heads/other",
                ..scope
            },
            Scope {
                pins: [[9; 32]; 4],
                ..scope
            },
        ] {
            assert_eq!(
                advance(&mut store, initial, foreign, next),
                Outcome::Conflict
            );
            assert_eq!(store, Ok(Some(initial.encode())));
        }
        let older_floor = Record {
            clock_floor: initial.clock_floor - 1,
            ..initial
        };
        assert_eq!(
            advance(&mut store, older_floor, scope, next),
            Outcome::Conflict
        );
        let substituted = Record {
            digest: next,
            ..initial
        };
        assert_eq!(
            advance(&mut store, substituted, scope, next),
            Outcome::Conflict
        );
        assert_eq!(advance(&mut store, initial, scope, next), Outcome::Advanced);
        assert_eq!(
            advance(&mut store, initial, scope, anchor_digest("competitor")),
            Outcome::Conflict
        );
        assert_eq!(
            store,
            Ok(Some(
                Record {
                    generation: 8,
                    digest: next,
                    ..initial
                }
                .encode()
            ))
        );
        for unavailable in [Ok(None), Err(())] {
            let mut store = unavailable;
            assert_eq!(
                advance(&mut store, initial, scope, next),
                Outcome::FreshnessUnknown
            );
            assert_eq!(store, unavailable);
        }
    }
}
