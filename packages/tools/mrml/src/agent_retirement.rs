//! Owner-authorized retirement of one generated edit worker projection.
use super::{OWNER, Session, check_layout, check_owner, expect_entries, lock_retirement};
use crate::agent_cli::{
    MAX_SOURCE, MAX_STATE, coding::digest, ensure_directory, ephemeral_path, io_error, plain_file,
    publish, publish_bytes, read_text, sync_directory,
};
use crate::sha256::Sha256;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAIN: &str = "refs/heads/main";
const OFFER: &str = "mrml-agent-retirement-offer-v1";
const TRUST: &str = "mrml-agent-retirement-trust-v1";
const PUBLICATION: &str = "mrml-agent-publication-v1";
const PACKAGE_ID: &str = "org.mrml.tool.build";
const MAX_OFFER: usize = 2048;
const MAX_SIGNED: usize = 128 * 1024;

struct Completion {
    initial: String,
    proposal: String,
    published: String,
    evidence: String,
    base: String,
}

impl Completion {
    fn restore(session: &Session, index: usize) -> Result<Self, String> {
        if session.coding.is_none() {
            return Err(
                "cleanup held: publication retirement requires a completed typed edit".into(),
            );
        }
        let base = session
            .scope
            .pinned_revision()
            .ok_or("cleanup held: no pinned Git baseline")?;
        let draft = session.retirement_draft(index)?;
        let completed_at = session
            .timeline
            .completed_at(index, session.jobs[index].attempt)
            .ok_or("cleanup held: no original completion event")?;
        let (proposal, revised) = session.restore_edit(index)?;
        let initial = session.snapshot(index)?;
        let published = digest(&revised);
        let journal = digest(&read_text(&session.path.join("state"), MAX_STATE)?);
        let evidence = format!(
            "{}baseline-revision\t{base}\ncompleted-unix\t{completed_at}\njournal\t{journal}\npublished-sha256\t{published}\n",
            draft
                .strip_suffix("publication\tawaiting-verified-main\n")
                .ok_or("invalid retirement preview")?,
        );
        Ok(Self {
            initial,
            proposal,
            published,
            evidence,
            base: base.to_owned(),
        })
    }
}

fn record<'a, const N: usize>(
    text: &'a str,
    version: &str,
    names: [&str; N],
) -> Result<[&'a str; N], String> {
    let mut rows = text
        .strip_suffix('\n')
        .ok_or("receipt requires a final LF")?
        .split('\n');
    if rows.next() != Some(version) {
        return Err("unexpected retirement receipt version".into());
    }
    let mut values = [""; N];
    for (slot, name) in values.iter_mut().zip(names) {
        let (key, value) = rows
            .next()
            .and_then(|line| line.split_once('\t'))
            .ok_or("incomplete retirement receipt")?;
        if key != name || value.is_empty() || value.chars().any(char::is_control) {
            return Err("unexpected retirement receipt field".into());
        }
        *slot = value;
    }
    if rows.next().is_some() {
        return Err("unexpected extra retirement receipt fields".into());
    }
    Ok(values)
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| b"0123456789abcdef".contains(&byte))
}

fn repository(value: &str) -> bool {
    let Some((host, path)) = value
        .strip_prefix("https://")
        .and_then(|url| url.split_once('/'))
    else {
        return false;
    };
    value.len() <= 256
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && path.ends_with(".git")
        && path.contains('/')
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

fn expired(expires: &str) -> Result<bool, String> {
    let end: u64 = expires.parse().map_err(|_| "invalid publication expiry")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "invalid local clock")?;
    if end.to_string() != expires {
        return Err("publication expiry requires canonical Unix seconds".into());
    }
    Ok(now.as_secs() >= end)
}

fn offer_path(session: &Session, step: &str) -> PathBuf {
    session.path.join(format!("{step}.retirement-offer.tsv"))
}

fn offer_text(
    session: &Session,
    completion: &Completion,
    repo: &str,
    nonce: &str,
) -> Result<String, String> {
    let name = session
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("missing session ID")?;
    Ok(format!(
        "{OFFER}\nrepository\t{repo}\nref\t{MAIN}\nsession\t{name}\nnonce\t{nonce}\n{}",
        completion.evidence,
    ))
}

fn verify_offer(session: &Session, completion: &Completion, text: &str) -> Result<String, String> {
    let mut rows = text.lines();
    let header = rows.next() == Some(OFFER);
    let repo = rows
        .next()
        .and_then(|row| row.strip_prefix("repository\t"))
        .filter(|repo| repository(repo))
        .ok_or("invalid offer repository")?;
    let nonce = rows
        .nth(2)
        .and_then(|row| row.strip_prefix("nonce\t"))
        .filter(|nonce| {
            !nonce.is_empty()
                && nonce.len() <= 80
                && nonce.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        })
        .ok_or("invalid retirement offer nonce")?;
    if !header || offer_text(session, completion, repo, nonce)? != text {
        return Err("cleanup held: the offer differs from restored completion evidence".into());
    }
    Ok(repo.to_owned())
}

pub(in crate::agent_cli) fn prepare(
    base: &Path,
    session_path: &Path,
    step: &str,
    repo: &str,
) -> Result<(), String> {
    if !repository(repo) {
        return Err(
            "expected the owner-configured canonical HTTPS repository URL ending in .git".into(),
        );
    }
    let _coordinator = lock_retirement(base, session_path)?;
    let session = Session::load(session_path.to_owned())?;
    let index = session.index(step)?;
    let completion = Completion::restore(&session, index)?;
    let path = offer_path(&session, step);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let challenge = ephemeral_path(session_path, "offer");
            let nonce = challenge
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(".offer-"))
                .ok_or("invalid offer nonce")?;
            publish(&path, &offer_text(&session, &completion, repo, nonce)?)?;
        }
        Err(err) => return Err(io_error(err)),
        Ok(_) => {}
    }
    let text = read_text(&path, MAX_OFFER)?;
    if verify_offer(&session, &completion, &text)? != repo {
        return Err(
            "cleanup held: this worker already has an offer for a different repository".into(),
        );
    }
    println!(
        "Retirement offer: {} (SHA-256 {})",
        path.display(),
        digest(&text)
    );
    println!("Publication remains pending for {repo} {MAIN}.");
    Ok(())
}

fn read_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    if !plain_file(&fs::symlink_metadata(path).map_err(io_error)?) {
        return Err("expected a regular signed publication file".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io_error)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > limit {
        return Err("signed retirement publication exceeds its size limit".into());
    }
    Ok(bytes)
}

fn signature_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn verify_publication(
    completion: &Completion,
    repo: &str,
    offer: &str,
    trust: &str,
    signed: &[u8],
) -> Result<(), String> {
    let [trusted_repo, branch, tip, key, expires] = record(
        trust,
        TRUST,
        [
            "repository",
            "ref",
            "tip",
            "publisher-sha3-512",
            "expires-unix",
        ],
    )?;
    if trusted_repo != repo
        || branch != MAIN
        || !hex(tip, completion.base.len())
        || tip == completion.base
        || !hex(key, 128)
        || expired(expires)?
    {
        return Err("cleanup held: invalid, expired or unrelated main trust pin".into());
    }
    let package =
        crate::package::parse(signed, true).map_err(|_| "invalid signed publication package")?;
    let [payload] = package.payloads.as_slice() else {
        return Err("expected one publication payload".into());
    };
    if package.id != PACKAGE_ID
        || package.class != "agent-publication"
        || package.version != 1
        || signature_hex(&package.key_id) != key
        || payload.name != "publication"
        || payload.purpose != "publication"
        || payload.architecture != "any"
        || payload.compression != "none"
        || payload.raw_len != payload.bytes.len()
    {
        return Err("cleanup held: unexpected publication package or untrusted publisher".into());
    }
    payload
        .verify()
        .map_err(|_| "invalid signed publication payload digest")?;
    let text = std::str::from_utf8(payload.bytes).map_err(|_| "publication must be UTF-8")?;
    let exact = format!(
        "{PUBLICATION}\nrepository\t{repo}\nref\t{MAIN}\ntip\t{tip}\noffer-sha256\t{}\npublished-sha256\t{}\nexpires-unix\t{expires}\n",
        digest(offer),
        completion.published,
    );
    if text != exact {
        return Err(
            "cleanup held: the publication receipt does not match this offer and exact result"
                .into(),
        );
    }
    Ok(())
}

fn persist_archive(
    archive: &Path,
    completion: &Completion,
    offer: &str,
    trust: &str,
    signed: &[u8],
) -> Result<(), String> {
    match fs::symlink_metadata(archive) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let parent = archive
                .parent()
                .ok_or("missing retirement evidence parent")?;
            let draft = ephemeral_path(parent, "retirement-evidence");
            fs::create_dir(&draft).map_err(io_error)?;
            publish(&draft.join("offer.tsv"), offer)?;
            publish(&draft.join("trust.tsv"), trust)?;
            publish(&draft.join("source"), &completion.initial)?;
            publish(&draft.join("proposal"), &completion.proposal)?;
            publish_bytes(&draft.join("publication.mrp"), signed)?;
            fs::rename(draft, archive).map_err(io_error)?;
            sync_directory(parent)?;
        }
        Err(err) => return Err(io_error(err)),
        Ok(_) => {}
    }
    ensure_directory(archive, false)?;
    if fs::symlink_metadata(archive.join("started")).is_ok() {
        return Err(
            "cleanup held: retirement already started; inspect the retained evidence".into(),
        );
    }
    expect_entries(
        archive,
        &[
            "offer.tsv",
            "trust.tsv",
            "source",
            "proposal",
            "publication.mrp",
        ],
    )?;
    if read_text(&archive.join("offer.tsv"), MAX_OFFER)? != offer
        || read_text(&archive.join("trust.tsv"), 1024)? != trust
        || read_text(&archive.join("source"), MAX_SOURCE)? != completion.initial
        || read_text(&archive.join("proposal"), crate::edit_batch::MAX_PROPOSAL)?
            != completion.proposal
        || read_bytes(&archive.join("publication.mrp"), MAX_SIGNED)? != signed
    {
        return Err("cleanup held: archived evidence failed restore verification".into());
    }
    Ok(())
}

fn remove_projection(path: &Path, source: &str, initial: &str, marker: &str) -> Result<(), String> {
    check_owner(path, marker)?;
    check_layout(path, source, initial)?;
    let checkout = path.join("checkout");
    let file = checkout.join(source);
    // Only unlink the checked projection's literal paths. Each directory removal requires emptiness.
    fs::remove_file(&file).map_err(io_error)?;
    let mut parent = file.parent().ok_or("missing source parent")?;
    while parent.starts_with(&checkout) {
        ensure_directory(parent, false)?;
        fs::remove_dir(parent).map_err(io_error)?;
        parent = parent.parent().ok_or("missing checkout parent")?;
    }
    for name in ["build", "scratch"] {
        let empty = path.join(name);
        expect_entries(&empty, &[])?;
        fs::remove_dir(empty).map_err(io_error)?;
    }
    check_owner(path, marker)?;
    expect_entries(path, &[OWNER])?;
    fs::remove_file(path.join(OWNER)).map_err(io_error)?;
    fs::remove_dir(path).map_err(io_error)?;
    Ok(())
}

pub(in crate::agent_cli) fn retire(
    root: &Path,
    base: &Path,
    session_path: &Path,
    step: &str,
    trust_file: &Path,
    publication: &Path,
) -> Result<(), String> {
    let _coordinator = lock_retirement(base, session_path)?;
    let session = Session::load(session_path.to_owned())?;
    let index = session.index(step)?;
    let archive = session.path.join(format!("{step}.retirement-evidence"));
    match fs::symlink_metadata(&archive) {
        Ok(_) => {
            ensure_directory(&archive, false)?;
            if fs::symlink_metadata(archive.join("started")).is_ok() {
                return Err(
                    "cleanup held: retirement already started; inspect the retained evidence"
                        .into(),
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_error(err)),
    }
    if !plain_file(&fs::symlink_metadata(trust_file).map_err(io_error)?) {
        return Err("expected an owner-provided regular trust file".into());
    }
    let trust_file = trust_file.canonicalize().map_err(io_error)?;
    if trust_file.starts_with(root) {
        return Err("owner trust file must be outside the checkout".into());
    }
    let trust = read_text(&trust_file, 1024)?;
    let completion = Completion::restore(&session, index)?;
    let offer = read_text(&offer_path(&session, step), MAX_OFFER)?;
    let repo = verify_offer(&session, &completion, &offer)?;
    let signed = read_bytes(publication, MAX_SIGNED)?;
    verify_publication(&completion, &repo, &offer, &trust, &signed)?;
    persist_archive(&archive, &completion, &offer, &trust, &signed)?;

    let restored = Session::load(session_path.to_owned())?;
    let exact = Completion::restore(&restored, index)?;
    verify_offer(&restored, &exact, &offer)?;
    verify_publication(&exact, &repo, &offer, &trust, &signed)?;
    let original = restored.worker_dir(index, &exact.initial, false)?;
    let marker = restored.worker_marker(Some(index))?;
    let source = &restored.steps[index].source;
    let parked = archive.join("projection");
    let receipt_hash = signature_hex(&Sha256::digest(&signed));
    let intent = format!("mrml-agent-retirement-v1\npublication-sha256\t{receipt_hash}\n");
    publish(&archive.join("started"), &intent)?;
    fs::rename(&original, &parked).map_err(io_error)?;
    sync_directory(original.parent().ok_or("missing worker parent")?)?;
    sync_directory(&archive)?;
    remove_projection(&parked, source, &exact.initial, &marker)?;
    publish(&archive.join("completed"), &intent)?;
    println!(
        "Retired worker {step}. Restored completion and publication evidence at {}.",
        archive.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_binds_the_owner_pin_and_exact_completion() {
        let initial = "# Old documentation\n";
        let revised = "# New documentation\n";
        let completion = Completion {
            initial: initial.into(),
            proposal: "synthetic edit proposal".into(),
            published: digest(revised),
            evidence: "synthetic completed attempt".into(),
            base: "1".repeat(40),
        };
        let repo = "https://git.example.org/mrml/project.git";
        let tip = "2".repeat(40);
        let offer = "synthetic offer\n";
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let body = format!(
            "{PUBLICATION}\nrepository\t{repo}\nref\t{MAIN}\ntip\t{tip}\noffer-sha256\t{}\npublished-sha256\t{}\nexpires-unix\t{expiry}\n",
            digest(offer),
            completion.published,
        );
        let mut private = Vec::new();
        for seed in 0..u32::try_from(crate::LAMPORT_PRIVATE_KEY_BYTES / 32).unwrap() {
            private.extend_from_slice(&Sha256::digest(&seed.to_le_bytes()));
        }
        let mut public = vec![0; crate::LAMPORT_PUBLIC_KEY_BYTES];
        crate::lamport_public_key(&private, &mut public).unwrap();
        let key = signature_hex(&crate::Sha3_512::digest(&public));
        let trust = format!(
            "{TRUST}\nrepository\t{repo}\nref\t{MAIN}\ntip\t{tip}\npublisher-sha3-512\t{key}\nexpires-unix\t{expiry}\n",
        );
        let payload = crate::package::BuildPayload {
            name: "publication",
            purpose: "publication",
            architecture: "any",
            compress: false,
            bytes: body.as_bytes(),
        };
        let mut signed = crate::package::build(
            PACKAGE_ID,
            "agent-publication",
            1,
            &[payload],
            Some(&private),
        )
        .unwrap();
        verify_publication(&completion, repo, offer, &trust, &signed).unwrap();
        for wrong in [
            trust.replace(MAIN, "refs/heads/review"),
            trust.replace(repo, "https://git.example.org/mrml/other.git"),
            trust.replace(&tip, &"3".repeat(40)),
            trust.replace(&key, &"f".repeat(128)),
            trust.replace(&expiry.to_string(), "1"),
            trust.clone() + "extra\tunrecognized\n",
        ] {
            assert!(verify_publication(&completion, repo, offer, &wrong, &signed).is_err());
        }
        assert!(
            verify_publication(&completion, repo, "new worker offer\n", &trust, &signed).is_err()
        );
        let wrong_result = Completion {
            published: digest("Unrelated change."),
            ..completion
        };
        assert!(verify_publication(&wrong_result, repo, offer, &trust, &signed).is_err());
        signed[350] ^= 1;
        assert!(verify_publication(&wrong_result, repo, offer, &trust, &signed).is_err());
    }
}
