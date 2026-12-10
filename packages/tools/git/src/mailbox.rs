//! Authenticated linear mailbox profile. Original signed objects are evidence;
//! mail application constructs a fresh unsigned history.
use super::{
    Commit, Index, IndexEntry, ObjectId, ObjectKind, Repository, dual_commit,
};
use mrml_crypto::{
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, Sha256, ml_dsa_65_verify,
};
use mrml_runtime::{Text, Vector, mrml_format as f};
use mrml_ssh::AllowedSigningKey;

pub type Result<T> = core::result::Result<T, &'static str>;
pub type Public = [u8; ML_DSA_65_PUBLIC_KEY_BYTES];
pub const DOMAIN: &[u8] = b"mrml.git.verified-mailbox.v1";
pub const LIMIT: usize = 8 * 1024 * 1024;
const MAX_COMMITS: usize = 64;
const MARK: &str = "MRML mailbox manifest v1\n";
const EPOCH: &str = "Mon Sep 17 00:00:00 2001";
const BAD: &str = "invalid or unsupported verified mailbox";
fn append(out: &mut Text, s: &str) -> Result<()> {
    if out.len().saturating_add(s.len()) > LIMIT {
        return Err("mailbox exceeds profile limit");
    }
    out.push_str(s);
    Ok(())
}
fn hex(bytes: &[u8]) -> Text {
    let mut out = Text::new();
    let alphabet = b"0123456789abcdef";
    for b in bytes {
        out.push(alphabet[(b >> 4) as usize] as char);
        out.push(alphabet[(b & 15) as usize] as char);
    }
    out
}
fn block(bytes: &[u8]) -> Text {
    let mut out = Text::new();
    for piece in bytes.chunks(48) {
        out.push(' ');
        out.push_str(&hex(piece));
        out.push('\n');
    }
    out
}
fn decode(input: &mut &str, max: usize) -> Result<Vector<u8>> {
    let mut out = Vector::new();
    while input.starts_with(' ') {
        let (line, next) = input.split_once('\n').ok_or(BAD)?;
        let data = &line.as_bytes()[1..];
        if data.is_empty()
            || data.len() > 96
            || data.len() % 2 != 0
            || out.len() + data.len() / 2 > max
        {
            return Err(BAD);
        }
        for pair in data.chunks_exact(2) {
            let digit = |c| match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                _ => Err(BAD),
            };
            out.push(digit(pair[0])? * 16 + digit(pair[1])?);
        }
        *input = next;
        if data.len() < 96 && input.starts_with(' ') {
            return Err(BAD);
        }
    }
    Ok(out)
}
pub fn binding(body: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(&[0]);
    h.update(&(body.len() as u64).to_be_bytes());
    h.update(body.as_bytes());
    h.finalize()
}
fn stamp(author: &str) -> Result<(&str, u64)> {
    let (rest, zone) = author.rsplit_once(' ').ok_or(BAD)?;
    let (who, time) = rest.rsplit_once(' ').ok_or(BAD)?;
    // The epoch timestamp is already UTC. The original offset stays in the signed bytes.
    if !mrml_git_core::valid_timezone(zone)
        || !who.ends_with('>')
        || !who.contains(" <")
        || who.len() > 180
        || !who.bytes().all(|b| matches!(b, 32..=126))
    {
        return Err("unsupported mail author or timezone");
    }
    let t = time.parse::<u64>().map_err(|_| BAD)?;
    if t > 253402300799 {
        return Err(BAD);
    }
    Ok((who, t))
}
fn date(t: u64) -> Text {
    // Gregorian civil date from days since the Unix epoch.
    let days = (t / 86400) as i64;
    let z = days + 719468;
    let era = z / 146097;
    let d = z % 146097;
    let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
    let doy = d - (365 * y + y / 4 - y / 100);
    let m = (5 * doy + 2) / 153;
    let day = doy - (153 * m + 2) / 5 + 1;
    let month = if m < 10 { m + 3 } else { m - 9 };
    let year = y + 400 * era + if month <= 2 { 1 } else { 0 };
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    f!(
        "{} {} {} {:02}:{:02}:{:02} +0000",
        day,
        months[(month - 1) as usize],
        year,
        t / 3600 % 24,
        t / 60 % 60,
        t % 60
    )
}
fn subject(c: &Commit) -> Result<&str> {
    let s = c.message.strip_suffix('\n').ok_or(BAD)?;
    if s.is_empty()
        || s.len() > 200
        || s.trim() != s
        || !s.bytes().all(|b| matches!(b, 32..=126))
        || s.starts_with('[')
    {
        return Err("profile requires a single printable subject");
    }
    Ok(s)
}
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !name.ends_with('.')
        && !name.contains("..")
}
struct Entry {
    name: Text,
    data: Text,
}
type Files = Vector<Entry>;
fn files(repo: &Repository, tree: ObjectId) -> Result<Files> {
    let raw = repo.read_object(tree).map_err(|_| BAD)?;
    if raw.kind != ObjectKind::Tree || raw.contents.len() > 16384 {
        return Err(BAD);
    }
    let mut out = Files::new();
    let mut total = 0usize;
    for e in crate::parse_tree_with_format(&raw.contents, repo.object_format()).map_err(|_| BAD)? {
        if e.mode != 0o100644
            || !safe_name(&e.name)
            || out.len() >= 128
            || out.last().is_some_and(|p| p.name >= e.name)
        {
            return Err("unsupported mailbox tree or filename");
        }
        let b = repo.read_object(e.id).map_err(|_| BAD)?;
        total += b.contents.len();
        if total > 512 * 1024 || b.kind != ObjectKind::Blob {
            return Err(BAD);
        }
        let data = core::str::from_utf8(&b.contents).map_err(|_| BAD)?;
        if data.is_empty()
            || !data.ends_with('\n')
            || !data.bytes().all(|b| matches!(b, 9 | 10 | 32..=126))
            || data.lines().any(|l| l.len() > 900)
        {
            return Err("profile requires nonempty LF-terminated text blobs");
        }
        out.push(Entry {
            name: e.name,
            data: data.into(),
        });
    }
    Ok(out)
}
fn delta(old: &Files, new: &Files) -> Result<Text> {
    let mut out = Text::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        let a = old.get(i);
        let b = new.get(j);
        let name = match (a, b) {
            (Some(x), Some(y)) => core::cmp::min(x.name.as_str(), y.name.as_str()),
            (Some(x), None) => &x.name,
            (None, Some(y)) => &y.name,
            _ => return Err(BAD),
        };
        let a = a.filter(|x| x.name == name);
        let b = b.filter(|x| x.name == name);
        i += a.is_some() as usize;
        j += b.is_some() as usize;
        if a.zip(b).is_some_and(|(x, y)| x.data == y.data) {
            continue;
        }
        append(&mut out, &f!("diff --git a/{name} b/{name}\n"))?;
        if a.is_none() {
            append(&mut out, "new file mode 100644\n")?;
        }
        if b.is_none() {
            append(&mut out, "deleted file mode 100644\n")?;
        }
        let before = a.map_or("", |x| x.data.as_str());
        let after = b.map_or("", |x| x.data.as_str());
        let ap = if a.is_some() {
            f!("a/{name}")
        } else {
            "/dev/null".into()
        };
        let bp = if b.is_some() {
            f!("b/{name}")
        } else {
            "/dev/null".into()
        };
        append(
            &mut out,
            &f!(
                "--- {ap}\n+++ {bp}\n@@ -{},{} +{},{} @@\n",
                a.is_some() as u8,
                before.lines().count(),
                b.is_some() as u8,
                after.lines().count()
            ),
        )?;
        for (prefix, data) in [("-", before), ("+", after)] {
            for line in data.lines() {
                append(&mut out, prefix)?;
                append(&mut out, line)?;
                append(&mut out, "\n")?;
            }
        }
    }
    if out.is_empty() {
        return Err("empty selected patches are unsupported");
    }
    Ok(out)
}
fn envelope(id: ObjectId, c: &Commit, n: usize, count: usize) -> Result<Text> {
    let (who, t) = stamp(&c.author)?;
    Ok(f!(
        "From {id} {EPOCH}\nFrom: {who}\nDate: {}\nSubject: [PATCH {n}/{count}] {}\n\n---\n",
        date(t),
        subject(c)?
    ))
}
fn log(id: ObjectId, c: &Commit) -> Result<Text> {
    let (_, time) = stamp(&c.author)?;
    Ok(f!("Log {id} {time} {}\n", subject(c)?))
}
fn cover(tip: ObjectId, base: ObjectId, count: usize) -> Text {
    f!(
        "From {tip} {EPOCH}\nFrom: MRML Mailbox <mailbox@localhost>\nDate: Thu, 1 Jan 1970 00:00:00 +0000\nSubject: [PATCH 0/{count}] Verified history\n\n{MARK}Format {}\nBase {base}\nTip {tip}\n",
        tip.format().name()
    )
}
pub fn prepare(
    repo: &Repository,
    base: ObjectId,
    tip: ObjectId,
    ssh: &AllowedSigningKey,
    pq: &Public,
) -> Result<Text> {
    let notes = repo
        .resolve_revision(dual_commit::NOTES)
        .map_err(|_| "missing original proof notes")?;
    let mut history = Vector::new();
    let mut cursor = tip;
    loop {
        if history.len() >= MAX_COMMITS {
            return Err("history exceeds profile limit");
        }
        let c = repo
            .read_commit(cursor)
            .map_err(|_| "missing original commit")?;
        history.push(cursor);
        match &c.parents[..] {
            [] => break,
            [parent] => cursor = *parent,
            _ => return Err("merge history is unsupported in mailbox v1"),
        }
    }
    history.reverse();
    let start = if base.is_zero() {
        0
    } else {
        history
            .iter()
            .position(|id| *id == base)
            .ok_or("base outside history")?
            + 1
    };
    if start >= history.len() || base.format() != tip.format() {
        return Err(BAD);
    }
    let count = history.len() - start;
    let mut body = cover(tip, base, count);
    let mut patches = Text::new();
    let mut previous = Files::new();
    for (i, id) in history.iter().copied().enumerate() {
        let raw = repo.read_object(id).map_err(|_| BAD)?;
        let c = repo.read_commit(id).map_err(|_| BAD)?;
        let proof = repo
            .commit_proof_at(id, notes)
            .map_err(|_| "missing original ML-DSA proof")?;
        if raw.contents.len() > 32768 {
            return Err(BAD);
        }
        dual_commit::verify_original(repo.object_format(), &raw.contents, &proof, ssh, pq)
            .map_err(|_| "original commit signature verification failed")?;
        append(&mut body, &log(id, &c)?)?;
        append(&mut body, "Original\n")?;
        append(&mut body, &block(&raw.contents))?;
        append(&mut body, "Proof\n")?;
        append(&mut body, &block(&proof))?;
        if i + 1 >= start {
            let next = files(repo, c.tree)?;
            if i >= start {
                append(&mut patches, &envelope(id, &c, i - start + 1, count)?)?;
                append(&mut patches, &delta(&previous, &next)?)?;
                append(&mut patches, "\n")?;
            }
            previous = next;
        }
    }
    append(&mut body, "End MRML history\n\n")?;
    append(&mut body, &patches)?;
    Ok(body)
}
pub fn seal(body: &str, signature: &[u8], authority: &Public) -> Result<Text> {
    ml_dsa_65_verify(authority, DOMAIN, &binding(body), signature)
        .map_err(|_| "invalid mailbox attestation")?;
    let (head, rest) = body.split_once(MARK).ok_or(BAD)?;
    let mut out = Text::from(head);
    append(&mut out, MARK)?;
    append(&mut out, "Attestation\n")?;
    append(&mut out, &block(signature))?;
    append(&mut out, rest)?;
    Ok(out)
}
struct Mail {
    id: ObjectId,
    commit: Commit,
    patch: Text,
}
pub struct Verified {
    pub ids: Vector<ObjectId>,
    originals: Vector<Vector<u8>>,
    base: ObjectId,
    mails: Vector<Mail>,
}
pub fn verify(
    mail: &str,
    base: ObjectId,
    tip: ObjectId,
    selected: Option<ObjectId>,
    ssh: &AllowedSigningKey,
    pq: &Public,
    authority: &Public,
) -> Result<Verified> {
    if mail.len() > LIMIT || base.format() != tip.format() {
        return Err(BAD);
    }
    let (head, suffix) = mail.split_once(MARK).ok_or(BAD)?;
    let mut rest = suffix
        .strip_prefix("Attestation\n")
        .ok_or("missing mailbox attestation")?;
    let sig = decode(&mut rest, ML_DSA_65_SIGNATURE_BYTES)?;
    let body = f!("{head}{MARK}{rest}");
    if seal(&body, &sig, authority)?.as_str() != mail {
        return Err(BAD);
    }
    let (header, tail) = rest.split_once("Log ").ok_or(BAD)?;
    if header != f!("Format {}\nBase {base}\nTip {tip}\n", tip.format().name()).as_str() {
        return Err("unexpected history selection or object format");
    }
    let mut records = Vector::new();
    let mut ids = Vector::new();
    let mut originals = Vector::new();
    let mut data = tail;
    loop {
        if records.len() >= MAX_COMMITS {
            return Err(BAD);
        }
        let (display, next) = data.split_once("\nOriginal\n").ok_or(BAD)?;
        let mut next = next;
        let raw = decode(&mut next, 32768)?;
        next = next.strip_prefix("Proof\n").ok_or(BAD)?;
        let proof = decode(&mut next, 8192)?;
        let id = mrml_git_core::hash_object(tip.format(), ObjectKind::Commit, &raw);
        dual_commit::verify_original(tip.format(), &raw, &proof, ssh, pq)
            .map_err(|_| "original signatures invalid or incomplete")?;
        let c = Commit::parse_with_format(&raw, tip.format()).map_err(|_| BAD)?;
        if !match (ids.last(), &c.parents[..]) {
            (None, []) => true,
            (Some(last), [parent]) => last == parent,
            _ => false,
        } || f!("Log {display}\n") != log(id, &c)?
        {
            return Err("log ancestry or metadata mismatch");
        }
        originals.push(raw);
        ids.push(id);
        records.push(c);
        if let Some(more) = next.strip_prefix("Log ") {
            data = more;
        } else {
            data = next.strip_prefix("End MRML history\n\n").ok_or(BAD)?;
            break;
        }
    }
    if ids.last() != Some(&tip) || selected.is_some_and(|id| !ids.contains(&id)) {
        return Err("missing selected commit");
    }
    let start = if base.is_zero() {
        0
    } else {
        ids.iter().position(|id| *id == base).ok_or(BAD)? + 1
    };
    let count = ids.len() - start;
    if count == 0 || !body.starts_with(cover(tip, base, count).as_str()) {
        return Err(BAD);
    }
    let mut mails = Vector::new();
    for (i, c) in records.into_iter().enumerate().skip(start) {
        let id = ids[i];
        data = data
            .strip_prefix(envelope(id, &c, i - start + 1, count)?.as_str())
            .ok_or("patch envelope mismatch")?;
        let (patch, remaining) = data.split_once("\n\n").ok_or(BAD)?;
        if !patch.starts_with("diff --git ") {
            return Err(BAD);
        }
        mails.push(Mail {
            id,
            commit: c,
            patch: f!("{patch}\n"),
        });
        data = remaining;
    }
    if !data.is_empty() {
        return Err("trailing mailbox data");
    }
    Ok(Verified { ids, originals, base, mails })
}

// Apply complete-file hunks in memory, then reproduce the canonical delta.
// Only patch messages supply file contents to the importer.
fn apply_delta(old: &Files, patch: &str) -> Result<Files> {
    let mut next: Files = old
        .iter()
        .map(|e| Entry {
            name: e.name.clone(),
            data: e.data.clone(),
        })
        .collect();
    let mut input = patch;
    while !input.is_empty() {
        let (first, more) = input.split_once('\n').ok_or(BAD)?;
        let (name, other) = first
            .strip_prefix("diff --git a/")
            .ok_or(BAD)?
            .split_once(" b/")
            .ok_or(BAD)?;
        if !safe_name(name) || name != other {
            return Err(BAD);
        }
        let (section, rest) = match more.find("\ndiff --git ") {
            Some(i) => (&more[..i + 1], &more[i + 1..]),
            None => (more, ""),
        };
        let (_, hunk) = section.split_once("\n@@ ").ok_or(BAD)?;
        let (_, lines) = hunk.split_once(" @@\n").ok_or(BAD)?;
        let mut content = Text::new();
        for l in lines.split_terminator('\n') {
            if let Some(added) = l.strip_prefix('+') {
                append(&mut content, added)?;
                append(&mut content, "\n")?;
            } else if !l.starts_with('-') {
                return Err(BAD);
            }
        }
        if let Some(i) = next.iter().position(|e| e.name == name) {
            next.remove(i);
        }
        if !section.starts_with("deleted file mode ") {
            next.push(Entry {
                name: name.into(),
                data: content,
            });
        }
        next.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        input = rest;
    }
    if delta(old, &next)?.as_str() != patch {
        return Err("patch does not apply exactly to base");
    }
    Ok(next)
}
impl Verified {
    /// Returns the length of the authenticated manifest prefix served by a mirror.
    pub fn mirror_prefix(&self, repo: &Repository, tips: [ObjectId; 2],
        ssh: &AllowedSigningKey, pq: &Public) -> core::result::Result<usize, (ObjectId, &'static str)> {
        let end = match self.ids.iter().position(|id| *id == tips[0]) {
            Some(i) => i,
            None => {
                let mut cursor = tips[0];
                for _ in 0..MAX_COMMITS {
                    if let Some(index) = self.ids.iter().position(|id| *id == cursor) {
                        return Err((tips[0], if index + 1 == self.ids.len() {
                            "mirror ahead of authenticated manifest"
                        } else { "diverged from authenticated manifest" }));
                    }
                    let commit = repo.read_commit(cursor).map_err(|_| (cursor, "missing commit"))?;
                    match &commit.parents[..] {
                        [] => return Err((tips[0], "diverged from authenticated manifest")),
                        [parent] => cursor = *parent,
                        _ => return Err((cursor, "uncovered merge ancestry")),
                    }
                }
                return Err((cursor, "ancestry exceeds verification limit"));
            }
        };
        for i in 0..=end {
            let id = self.ids[i];
            let object = repo.read_object(id).map_err(|_| (id, "missing commit"))?;
            if object.kind != ObjectKind::Commit || object.contents[..] != self.originals[i][..] {
                return Err((id, "original commit bytes differ"));
            }
            let proof = repo.commit_proof_at(id, tips[1]).map_err(|e| (id, match e {
                super::RepositoryError::ReferenceMissing => "missing proof",
                _ => "malformed or unreadable proof",
            }))?;
            dual_commit::verify_original(id.format(), &object.contents, &proof, ssh, pq)
                .map_err(|_| (id, "invalid signature or unauthorized signer"))?;
        }
        Ok(end + 1)
    }

    pub fn import(&self, repo: &Repository, branch: &str) -> Result<ObjectId> {
        if repo.object_format() != self.base.format()
            || !safe_name(branch)
            || branch.ends_with(".lock")
            || repo.current_branch().map_err(|_| BAD)?.as_deref() == Some(branch)
        {
            return Err("choose an unused simple branch in the matching object format");
        }
        let mut parent = self.base;
        let mut state = if parent.is_zero() {
            Files::new()
        } else {
            files(
                repo,
                repo.read_commit(parent)
                    .map_err(|_| "destination missing exact base")?
                    .tree,
            )?
        };
        for m in &self.mails {
            state = apply_delta(&state, &m.patch)?;
            let mut index = Index::empty_with_format(repo.object_format());
            for entry in &state {
                let id = repo
                    .write_object(ObjectKind::Blob, entry.data.as_bytes())
                    .map_err(|_| BAD)?;
                index.upsert(IndexEntry {
                    path: entry.name.clone(),
                    id,
                    mode: 0o100644,
                    size: entry.data.len() as u32,
                    stage: 0,
                });
            }
            let tree = repo.write_tree_from_index(&index).map_err(|_| BAD)?;
            if tree != m.commit.tree {
                return Err("applied patch tree differs from original");
            }
            let mut raw = f!("tree {tree}\n");
            if !parent.is_zero() {
                raw.push_str(&f!("parent {parent}\n"));
            }
            let (_, t) = stamp(&m.commit.author)?;
            raw.push_str(&f!(
                "author {}\ncommitter MRML Mailbox Import <mailbox@localhost> {t} +0000\n\n{}",
                m.commit.author,
                m.commit.message
            ));
            parent = repo
                .write_object(ObjectKind::Commit, raw.as_bytes())
                .map_err(|_| BAD)?;
            if parent == m.id {
                return Err(BAD);
            }
        }
        let reference = f!("refs/heads/{branch}");
        let path = mrml_runtime::join_path(&repo.git_dir, &reference);
        let lock = f!("{path}.lock");
        let mut file =
            mrml_runtime::File::create_new(&lock).map_err(|_| "destination branch locked")?;
        let result = (|| {
            if repo.read_reference(&reference).map_err(|_| BAD)?.is_some() {
                return Err("destination branch already exists");
            }
            file.write_all(f!("{parent}\n").as_bytes())
                .and_then(|_| file.sync())
                .map_err(|_| BAD)?;
            drop(file);
            mrml_runtime::rename_file(&lock, &path).map_err(|_| BAD)?;
            Ok(parent)
        })();
        if result.is_err() {
            let _ = mrml_runtime::remove_file(&lock);
        }
        result
    }
}

#[cfg(test)]
mod timezone_tests {
    use crate::ObjectFormat;
    use super::*;

    #[test]
    fn original_author_offsets_render_the_same_utc_envelope() {
        let id = ObjectId::Sha1([1; 20]);
        for zone in ["-0330", "+0545", "+1400", "+0000"] {
            let raw = f!("tree {id}\nauthor A <a@example.invalid> 3600 {zone}\ncommitter B <b@example.invalid> 3600 +0000\n\nsubject\n");
            let commit = Commit::parse_with_format(raw.as_bytes(), ObjectFormat::Sha1).unwrap();
            assert!(commit.author.ends_with(zone));
            assert!(envelope(id, &commit, 1, 1).unwrap().contains("Date: 1 Jan 1970 01:00:00 +0000\n"));
        }
        for invalid in ["+1460", "+1401", "-0a00", "0000"] {
            assert!(stamp(&f!("A <a@example.invalid> 3600 {invalid}")).is_err());
        }
    }

    #[test]
    fn signed_negative_offset_history_preserves_original_bytes() {
        use mrml_crypto::{ed25519_public, ml_dsa_65_keygen, ml_dsa_65_sign, ML_DSA_65_SECRET_KEY_BYTES};
        let ssh = AllowedSigningKey::Ed25519(ed25519_public(&[5; 32]));
        let mut public = [0; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&[6; 32], &mut public, &mut secret).unwrap();
        let sign = |domain: &[u8], digest: &[u8]| {
            let mut sig = [0; ML_DSA_65_SIGNATURE_BYTES];
            ml_dsa_65_sign(&secret, domain, digest, &[7; 32], &mut sig).unwrap();
            sig
        };
        for (format, header) in [(ObjectFormat::Sha1, "gpgsig"), (ObjectFormat::Sha256, "gpgsig-sha256")] {
            let base = ObjectId::zero(format);
            let headers = f!("tree {base}\nauthor A <a@example.invalid> 3600 -0330\ncommitter B <b@example.invalid> 3600 +0000\n");
            let payload = f!("{headers}\nsubject\n");
            let armor = mrml_ssh::sign_ed25519_git(&[5; 32], payload.as_bytes()).unwrap();
            let raw = f!("{headers}{header} {}\n\nsubject\n", armor.trim_end().replace('\n', "\n "));
            let id = mrml_git_core::hash_object(format, ObjectKind::Commit, raw.as_bytes());
            let c = Commit::parse_with_format(raw.as_bytes(), format).unwrap();
            let mut proof: Vector<u8> = dual_commit::DUAL_NOTE_HEADER.iter().copied().collect();
            proof.extend(sign(dual_commit::DUAL_COMMIT_DOMAIN, &dual_commit::dual_commit_binding(raw.as_bytes())));
            let body = f!("{}{}Original\n{}Proof\n{}End MRML history\n\n{}diff --git a/file b/file\n\n",
                cover(id, base, 1), log(id, &c).unwrap(), block(raw.as_bytes()), block(&proof), envelope(id, &c, 1, 1).unwrap());
            let mail = seal(&body, &sign(DOMAIN, &binding(&body)), &public).unwrap();
            let verified = verify(&mail, base, id, Some(id), &ssh, &public, &public).unwrap();
            assert_eq!(&verified.originals[0][..], raw.as_bytes());
            let changed = raw.replace("-0330", "+0000");
            assert!(dual_commit::verify_original(format, changed.as_bytes(), &proof, &ssh, &public).is_err());
        }
    }
}
