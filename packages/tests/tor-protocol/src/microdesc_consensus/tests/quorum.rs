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

use crate::authority_netdoc::utc;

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

const KEY_0: &str = "9B5F2DDED2A640595DF484E9945ED2E480CC4D75E142B6C72554B14181EC7675FEE4A93D732A8D9FB91B608000E0480ED852497BCA9E6E05DD4597160E8C916E3BCCD68BC1B4783CC053ECB35E2BC5B4FECD15BBDE2ACBE78195C434C3691C42E17219B514BE17C73DAB0CC47885ACA2AF57333C6806DCE25207DE85F7397CE256BF1A5B7FDDFB3F3C84CB9F7EC5B66FBCCB96C5BD7B8176A5AE89BE9825B5327DA4C7299F770A570A1AF7A305D5C1D095A5330F72BFA3230726D78DD8798D65258467F944F07EE0419A01F2E9ED66BB1734A5A921EB54B341BE1588CCFC6BCEF82646EF750F5D8AE73ACC9EEB9CAB8680B44415709F78C503DD570CF9CCB8A5";
const SIG_0: &str = "6F04DBDDE4D5EB3D595BEF4E66E7D3E981C7FCD01DCEA8A288DBF071283E86FF7E124B4C3FB9F0BD41A5ABCB15FCFF65065EDA5758E3AD96ED3B09E33AB2E10F6F6E3A1A7D7CB37B668B28A8794CD2F7624845137FCF7BFF53432271631C16B036BD5613A579FC2BA47D48616EF0C3E6D0C93138E001B65D07C7E6D56E3713163043FB10924CCE4BD58B535174C0529AF0F96F284978B446D053FD39CE05F8BD2058F76E07F8B7D127E823CE63D4886DD36B6921F2FE97572FB4316F76A4EB7361FA7365B9A23B5BC3EAE4C1E4568B0BFA519B2ACAF0B9437EA11D62A90833550860B904EEA492B01D2DEAA60AE04894E14CC1C289484DDF93D369F15A242803";
const KEY_1: &str = "BFA9DFDCD07BDFC3761739352C239466EA30FD6B5ADF48C1B25407BE17415268346CC5C38C01448340898E6537203B4C83379ABFE2318C747F54890C1768A5795E1F7E24F429AFF0E08A96ED2068D11A4674F2B092DE0ADA61A47496DB74285B32A5B12D2CF1B455ED2429371D204FA2786BDB328E4749B438E5792112DBCE43A760B7D7349C10F9FFA0C72A82EF8561A05F137D2DDB3990D97F463C48C8975552299C725139079E8D30B097AF36CCDBA3E6D52A05F2976DB4B9BF92D9E346DBC36B33C66C7DF168D8ACCEE235046F4BF25C0B271B8A013AA421CBE5D3712364480883B6C6AB1AA3A0422C64566FE1E3155E1FE0549E30E8FE8F92A87C340591";
const SIG_1: &str = "25BF1618D619A1CC86542E63A0D951F230712BA08856CD9205EB1DCCA9C5DEE749AC8DA431D24F5FC4C651746BD7DD5B78FC5123B7039D7F2AB60040220A5F26747DCCAB16022EDAEF0F1E0F929732A173ABF7DC98E28BCE00924F78030C6156A4E0DD02D36D09B25034D1A25521C6BB0062E62079129842EC2884E0A0D2BAAEF0C0395DC66A1D1F64BEDFDF681D01081CE533AD4A4FB2291AAE5987292027D72692A404348624AEC18E595FCB254C433D04E87950786535861E44ECFCDC989D87122C5C95186A8E144B83FEEA22C589F7418A214CCC52D6F598E866D3D966133B1827ABA1B19B5A1B6CA42A8CB3EA83133430F42CF5BCD2EAAD12C680D7C0E0";
fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// Detached signatures from disposable RSA-2048 keys with exponent 65537.
#[test]
fn detached_signatures_require_two_selected_keys_on_one_document() {
    let keys = [bytes(KEY_0), bytes(KEY_1)];
    let signatures = [bytes(SIG_0), bytes(SIG_1)];
    let pins = keys.each_ref().map(|key| Sha256::digest(key));
    let (body, suffix) = fixture();
    let document = body + &suffix;
    let changed = document.replace("contact Example", "contact Other");
    let verify = |doc: &str, key: usize, sig: usize| {
        let signed = parse(doc.as_bytes()).unwrap().signed_bytes;
        SyntheticVerdict {
            authority: pins[key],
            signed_digest: Sha256::digest(signed),
            valid: mrml_crypto::verify_directory_sha256(&keys[key], signed, &signatures[sig]),
        }
    };
    let decide = |votes: &[SyntheticVerdict]| {
        quorum(document.as_bytes(), &pins, "2026-01-01 00:00:00", votes)
    };
    let a = verify(&document, 0, 0);
    let b = verify(&document, 1, 1);
    assert_eq!(decide(&[a, b]), Some(()));
    assert_eq!(decide(&[a]), None);
    assert_eq!(decide(&[a, a]), None);
    assert_eq!(decide(&[a, verify(&document, 1, 0)]), None);
    let altered = verify(&changed, 1, 1);
    assert!(!altered.valid);
    assert_eq!(decide(&[a, altered]), None);
}

// Optional direct-key policy fixture. A deployment owner would have to authenticate,
// renew and revoke this entire roster independently of the directory. No Config
// reader currently issues it. Each RSA-2048 modulus implies exponent 65537.
#[derive(Clone, Copy)]
struct FixtureSigner<'a> {
    authority: [u8; 32],
    modulus: &'a [u8; 256],
}

struct FixtureRoster<'a> {
    signers: &'a [FixtureSigner<'a>],
    valid_from: &'a str,
    valid_until: &'a str,
}

impl FixtureRoster<'_> {
    fn checks_quorum(
        &self,
        doc: &[u8],
        now: Option<&str>,
        signatures: &[([u8; 32], &[u8])],
    ) -> Option<()> {
        let now = utc(now?)?;
        if !(utc(self.valid_from)? <= now && now < utc(self.valid_until)?)
            || self.signers.is_empty()
            || self.signers.len() > super::super::MAX_SIGNATURES
            || signatures.len() > self.signers.len()
        {
            return None;
        }
        let mut authorities = Vec::new();
        for (index, signer) in self.signers.iter().enumerate() {
            if authorities.contains(&signer.authority)
                || self.signers[..index]
                    .iter()
                    .any(|s| s.modulus == signer.modulus)
            {
                return None;
            }
            authorities.push(signer.authority);
        }
        let signed = parse(doc)?.signed_bytes;
        let digest = Sha256::digest(signed);
        let mut votes = Vec::new();
        for &(authority, signature) in signatures {
            let signer = self.signers.iter().find(|s| s.authority == authority)?;
            votes.push(SyntheticVerdict {
                authority,
                signed_digest: digest,
                valid: mrml_crypto::verify_directory_sha256(signer.modulus, signed, signature),
            });
        }
        quorum(doc, &authorities, now, &votes)
    }
}

#[test]
fn fixture_roster_requires_current_independently_selected_keys() {
    let first: [u8; 256] = bytes(KEY_0).try_into().unwrap();
    let second: [u8; 256] = bytes(KEY_1).try_into().unwrap();
    let mut rotated = second;
    rotated[10] ^= 1;
    let a = FixtureSigner {
        authority: [11; 32],
        modulus: &first,
    };
    let b = FixtureSigner {
        authority: [22; 32],
        modulus: &second,
    };
    let now = Some("2026-01-01 00:10:00");
    let (body, suffix) = fixture();
    let doc = body + &suffix;
    let sa = bytes(SIG_0);
    let sb = bytes(SIG_1);
    let votes = [(a.authority, sa.as_slice()), (b.authority, sb.as_slice())];
    let check = |pair: [FixtureSigner; 2], time, votes: &[([u8; 32], &[u8])]| {
        FixtureRoster {
            signers: &pair,
            valid_from: "2026-01-01 00:10:00",
            valid_until: "2026-01-01 00:30:00",
        }
        .checks_quorum(doc.as_bytes(), time, votes)
    };
    assert_eq!(check([a, b], now, &votes), Some(()));
    assert_eq!(check([a, b], None, &votes), None);
    assert_eq!(check([a, b], Some("2026-01-01 00:09:59"), &votes), None);
    assert_eq!(check([a, b], Some("2026-01-01 00:30:00"), &votes), None);
    assert_eq!(
        check(
            [
                a,
                FixtureSigner {
                    modulus: &rotated,
                    ..b
                }
            ],
            now,
            &votes
        ),
        None
    );
    assert_eq!(
        check(
            [
                a,
                FixtureSigner {
                    modulus: &first,
                    ..b
                }
            ],
            now,
            &votes
        ),
        None
    );
    assert_eq!(
        check([a, b], now, &[votes[0], ([33; 32], sb.as_slice())]),
        None
    );
    assert_eq!(check([a, b], now, &votes[..1]), None);
}

// Public test vectors independently generated with OpenSSL raw PKCS#1 signatures.
mod cert_vectors {
    include!("certified_vectors.rs");
    pub(super) const AUTHORITIES: [([u8; 270], &str); 2] = [(PIN0, CERT0), (PIN1, CERT1)];
    pub(super) const DOC: &str = CONSENSUS;
}

fn certificate_quorum(
    doc: &[u8],
    configured: &[([u8; 270], &str)],
    now: Option<&str>,
) -> Option<()> {
    use crate::authority_netdoc::{key_pin, object};
    let now = now?;
    if configured.is_empty() || configured.len() > super::super::MAX_SIGNATURES {
        return None;
    }
    let parsed = parse(doc)?;
    let pins: Vec<_> = configured
        .iter()
        .map(|(pin, _)| Sha256::digest(pin))
        .collect();
    let mut section = std::str::from_utf8(parsed.signature_section).ok()?;
    let mut votes = Vec::new();
    let mut signing_keys = Vec::new();
    while !section.is_empty() {
        let (line, tail) = section.split_once('\n')?;
        section = tail;
        let mut ids = line.strip_prefix("directory-signature sha256 ")?.split(' ');
        let identity = ids.next()?;
        let signer = ids.next()?;
        let index = configured
            .iter()
            .position(|(pin, _)| key_pin::fingerprint(pin) == identity)?;
        let (pin, certificate) = &configured[index];
        let key = key_pin::certified_modulus(certificate.as_bytes(), pin, Some(now))?;
        let mut der = *pin;
        der[9..265].copy_from_slice(&key);
        if key_pin::fingerprint(&der) != signer || signing_keys.contains(&key) {
            return None;
        }
        signing_keys.push(key);
        let sig = key_pin::signature(object(&mut section, &["SIGNATURE"])?)?;
        votes.push(SyntheticVerdict {
            authority: pins[index],
            signed_digest: Sha256::digest(parsed.signed_bytes),
            valid: mrml_crypto::verify_directory_sha256(&key, parsed.signed_bytes, &sig),
        });
    }
    quorum(doc, &pins, now, &votes)
}
#[test]
fn independently_certified_signers_over_one_consensus() {
    use cert_vectors::{AUTHORITIES, DOC};
    let now = Some("2026-01-01 00:01:00");
    assert!(certificate_quorum(DOC.as_bytes(), &AUTHORITIES, now).is_some());
    let mut swapped = AUTHORITIES;
    swapped[0].1 = AUTHORITIES[1].1;
    assert!(certificate_quorum(DOC.as_bytes(), &swapped, now).is_none());
    assert!(
        certificate_quorum(
            DOC.replace("300 300", "300 301").as_bytes(),
            &AUTHORITIES,
            now
        )
        .is_none()
    );
    assert!(certificate_quorum(DOC.as_bytes(), &AUTHORITIES, None).is_none());
    assert!(
        certificate_quorum(
            &DOC.as_bytes()[..DOC.rfind("directory-signature ").unwrap()],
            &AUTHORITIES,
            now
        )
        .is_none()
    );
}
