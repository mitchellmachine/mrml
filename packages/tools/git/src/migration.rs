//! Bounded offline migration of ref-reachable Git objects. No checkout or transport.
use super::{NOTES, ObjectFormat, ObjectId, ObjectKind, Repository, validate_reference};
use mrml_runtime::{
    Text, Vector, join_path, mrml_format as f, path_exists, read_file_text_bounded, write_new_file,
};
use mrml_ssh::AllowedSigningKey;
type Result<T> = core::result::Result<T, &'static str>;
const BAD: &str = "invalid or unsupported migration graph";
const LIMIT: usize = 32 * 1024 * 1024;
const CAP: usize = 4096;
type Roots = Vector<(Text, ObjectId)>;
struct Entry {
    old: ObjectId,
    new: ObjectId,
    kind: ObjectKind,
    raw: Vector<u8>,
    converted: Vector<u8>,
    evidence: bool,
    signed: bool,
}
pub struct Plan {
    entries: Vector<Entry>,
    refs: Roots,
    head: Text,
    bytes: usize,
}
type Public = [u8; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES];

fn copy(out: &mut Vector<u8>, bytes: &[u8]) -> Result<()> {
    out.try_extend_from_slice(bytes)
        .map_err(|_| "migration allocation failed")
}
fn roots(repo: &Repository) -> Result<Roots> {
    for p in [
        "shallow",
        "info/grafts",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "commondir",
        "worktrees",
        "reftable",
    ] {
        if path_exists(&join_path(&repo.git_dir, p)) {
            return Err("unsupported shared, shallow, or alternate repository");
        }
    }
    // These pseudo-refs and sequencer directories can name commits outside
    // the selected ref graph. An interrupted operation is not a settled source.
    let admin = mrml_runtime::read_directory(&repo.git_dir).map_err(|_| BAD)?;
    for marker in [
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "REBASE_HEAD",
        "rebase-apply",
        "rebase-merge",
        "sequencer",
        "BISECT_START",
    ] {
        if admin.iter().any(|entry| {
            entry.name.as_str() == marker || cfg!(windows) && entry.name.eq_ignore_ascii_case(marker)
        }) {
            return Err("finish the in-progress Git operation before migration");
        }
    }
    let out: Roots = repo
        .ref_graph_roots()
        .map_err(|_| BAD)?
        .into_iter()
        .filter(|(name, _)| name != "HEAD")
        .collect();
    if out.is_empty() || out.len() > CAP {
        return Err(BAD);
    }
    for (name, _) in &out {
        validate_reference(name).map_err(|_| BAD)?;
        if !(name.starts_with("refs/heads/") || name.starts_with("refs/tags/") || name == NOTES) {
            return Err("unsupported ref namespace");
        }
    }
    Ok(out)
}
fn id(hex: &str) -> Result<ObjectId> {
    ObjectId::parse(hex)
        .filter(|v| v.to_hex().as_str() == hex)
        .ok_or(BAD)
}
fn bytes(text: &str) -> Result<Vector<u8>> {
    let mut out = Vector::new();
    copy(&mut out, text.as_bytes())?;
    Ok(out)
}
impl Plan {
    pub fn read(repo: &Repository, ssh: &AllowedSigningKey, pq: &Public) -> Result<Self> {
        if repo.object_format() != ObjectFormat::Sha1 {
            return Err("SHA-1 source required");
        }
        let refs = roots(repo)?;
        let head =
            read_file_text_bounded(&join_path(&repo.git_dir, "HEAD"), 1024).map_err(|_| BAD)?;
        let branch = head
            .trim_end_matches('\n')
            .strip_prefix("ref: ")
            .ok_or("symbolic branch HEAD required")?;
        if !refs
            .iter()
            .any(|(n, _)| n == branch && n.starts_with("refs/heads/"))
        {
            return Err("unborn or missing HEAD");
        }
        let mut plan = Self {
            entries: Vector::new(),
            refs,
            head,
            bytes: 0,
        };
        for evidence in [false, true] {
            for i in 0..plan.refs.len() {
                let (name, old) = &plan.refs[i];
                if (name == NOTES) != evidence {
                    continue;
                }
                let branch = name.starts_with("refs/heads/") || evidence;
                let old = *old;
                plan.visit(
                    repo,
                    old,
                    if branch {
                        Some(ObjectKind::Commit)
                    } else {
                        None
                    },
                    evidence,
                    0,
                    ssh,
                    pq,
                )?;
            }
        }
        plan.entries
            .sort_unstable_by(|a, b| a.old.as_bytes().cmp(b.old.as_bytes()));
        Ok(plan)
    }
    fn visit(
        &mut self,
        repo: &Repository,
        old: ObjectId,
        want: Option<ObjectKind>,
        evidence: bool,
        depth: usize,
        ssh: &AllowedSigningKey,
        pq: &Public,
    ) -> Result<ObjectId> {
        if let Some(e) = self.entries.iter().find(|e| e.old == old) {
            return if want.is_none_or(|k| k == e.kind) {
                Ok(e.new)
            } else {
                Err(BAD)
            };
        }
        if depth > 128 || self.entries.len() >= CAP {
            return Err("migration graph limit exceeded");
        }
        let obj = repo
            .read_object(old)
            .map_err(|_| "source object unavailable")?;
        self.bytes = self.bytes.checked_add(obj.contents.len()).ok_or(BAD)?;
        let kind = obj.kind;
        let raw = obj.contents;
        if self.bytes > LIMIT
            || want.is_some_and(|k| k != kind)
            || mrml_git_core::hash_object(ObjectFormat::Sha1, kind, &raw) != old
        {
            return Err(BAD);
        }
        let mut signed = false;
        let mut converted = Vector::new();
        match kind {
            ObjectKind::Blob => copy(&mut converted, &raw)?,
            ObjectKind::Tree => {
                let mut cursor = 0;
                let mut last = Text::new();
                let mut names = Vector::<Text>::new();
                for e in crate::parse_tree_with_format(&raw, ObjectFormat::Sha1).map_err(|_| BAD)? {
                    let (mode, k) = match e.mode {
                        0o40000 => ("40000", ObjectKind::Tree),
                        0o100644 => ("100644", ObjectKind::Blob),
                        0o100755 => ("100755", ObjectKind::Blob),
                        0o120000 => ("120000", ObjectKind::Blob),
                        0o160000 => {
                            return Err("gitlink requires an independent submodule mapping");
                        }
                        _ => return Err(BAD),
                    };
                    let prefix = f!("{mode} {}\0", e.name);
                    let key = if k == ObjectKind::Tree {
                        f!("{}/", e.name)
                    } else {
                        e.name.clone()
                    };
                    if !raw[cursor..].starts_with(prefix.as_bytes())
                        || key <= last
                        || e.name.eq_ignore_ascii_case(".git")
                    {
                        return Err(BAD);
                    }
                    if names.len() >= CAP || names.contains(&e.name) {
                        return Err("invalid or oversized tree");
                    }
                    names.push(e.name.clone());
                    last = key;
                    cursor += prefix.len() + 20;
                    let new = self.visit(repo, e.id, Some(k), evidence, depth + 1, ssh, pq)?;
                    copy(&mut converted, prefix.as_bytes())?;
                    copy(&mut converted, new.as_bytes())?;
                }
            }
            ObjectKind::Commit | ObjectKind::Tag => {
                let sep = raw.windows(2).position(|b| b == b"\n\n").ok_or(BAD)?;
                let header = core::str::from_utf8(&raw[..sep]).map_err(|_| BAD)?;
                let msg = &raw[sep + 2..];
                let mut lines = header.lines().peekable();
                let mut rewritten = Text::new();
                if kind == ObjectKind::Commit {
                    let tree = id(lines
                        .next()
                        .and_then(|l| l.strip_prefix("tree "))
                        .ok_or(BAD)?)?;
                    rewritten.push_str(&f!(
                        "tree {}\n",
                        self.visit(
                            repo,
                            tree,
                            Some(ObjectKind::Tree),
                            evidence,
                            depth + 1,
                            ssh,
                            pq
                        )?
                    ));
                    while let Some(parent) = lines.peek().and_then(|l| l.strip_prefix("parent ")) {
                        let parent = id(parent)?;
                        lines.next();
                        rewritten.push_str(&f!(
                            "parent {}\n",
                            self.visit(
                                repo,
                                parent,
                                Some(ObjectKind::Commit),
                                evidence,
                                depth + 1,
                                ssh,
                                pq
                            )?
                        ));
                    }
                    for prefix in ["author ", "committer "] {
                        let line = lines.next().filter(|l| l.starts_with(prefix)).ok_or(BAD)?;
                        rewritten.push_str(line);
                        rewritten.push('\n');
                    }
                    for line in lines {
                        if line.starts_with("gpgsig ") && !signed {
                            signed = true;
                        } else if !(signed && line.starts_with(' ')) {
                            return Err("unsupported commit header");
                        }
                    }
                    if signed {
                        repo.verify_dual_commit(old, ssh, pq).map_err(
                            |_| "original signed commit lacks a valid pinned dual proof",
                        )?;
                    }
                } else {
                    let target = id(lines
                        .next()
                        .and_then(|l| l.strip_prefix("object "))
                        .ok_or(BAD)?)?;
                    let typ = lines.next().ok_or(BAD)?;
                    let k = match typ {
                        "type commit" => ObjectKind::Commit,
                        "type tree" => ObjectKind::Tree,
                        "type tag" => ObjectKind::Tag,
                        "type blob" => ObjectKind::Blob,
                        _ => return Err(BAD),
                    };
                    let new = self.visit(repo, target, Some(k), evidence, depth + 1, ssh, pq)?;
                    rewritten.push_str(&f!("object {new}\n{typ}\n"));
                    let tag = lines.next().filter(|l| l.starts_with("tag ")).ok_or(BAD)?;
                    rewritten.push_str(tag);
                    rewritten.push('\n');
                    if let Some(tagger) = lines.next() {
                        if !tagger.starts_with("tagger ") {
                            return Err(BAD);
                        }
                        rewritten.push_str(tagger);
                        rewritten.push('\n');
                    }
                    if lines.next().is_some() || msg.windows(11).any(|w| w == b"-----BEGIN ") {
                        return Err("unsupported signed or extended tag");
                    }
                }
                if header.contains('\r') || header.contains('\0') {
                    return Err(BAD);
                }
                converted = bytes(&rewritten)?;
                converted.push(b'\n');
                copy(&mut converted, msg)?;
            }
        }
        let new = mrml_git_core::hash_object(ObjectFormat::Sha256, kind, &converted);
        if !evidence
            && self
                .entries
                .iter()
                .any(|e| !e.evidence && e.new == new && e.old != old)
        {
            return Err("non-reversible object mapping");
        }
        if self.entries.len() >= CAP {
            return Err("migration graph limit exceeded");
        }
        self.entries.push(Entry {
            old,
            new,
            kind,
            raw,
            converted,
            evidence,
            signed,
        });
        Ok(new)
    }
    fn get(&self, old: ObjectId) -> Result<&Entry> {
        self.entries.iter().find(|e| e.old == old).ok_or(BAD)
    }
    pub fn rewritten_commit(&self, id: ObjectId) -> Result<ObjectId> {
        let entry = self.get(id)?;
        if entry.evidence || entry.kind != ObjectKind::Commit {
            return Err(BAD);
        }
        Ok(entry.new)
    }
    pub fn manifest(&self) -> Result<Text> {
        let mut out = f!(
            "MRML fixture migration v1\nsource sha1\ndestination sha256\nrewritten-commits unsigned\nHEAD {}",
            self.head
        );
        for (name, old) in &self.refs {
            let target = if name == NOTES {
                Text::from("archive-only")
            } else {
                self.get(*old)?.new.to_hex()
            };
            out.push_str(&f!("ref {name} {old} {target}\n"));
        }
        for e in &self.entries {
            let strong = mrml_git_core::hash_object(ObjectFormat::Sha256, e.kind, &e.raw);
            let target = if e.evidence {
                Text::from("archive-only")
            } else {
                e.new.to_hex()
            };
            let status = if e.signed {
                "original-dual-verified"
            } else {
                "no-original-signature"
            };
            out.push_str(&f!(
                "object {} {} {strong} {target} {status}\n",
                e.kind.name(),
                e.old
            ));
        }
        Ok(out)
    }
    pub fn materialize(&self, dir: &str, original: bool) -> Result<Repository> {
        let fmt = if original {
            ObjectFormat::Sha1
        } else {
            ObjectFormat::Sha256
        };
        let repo = Repository::init_with_format(dir, fmt).map_err(|_| BAD)?;
        for e in &self.entries {
            if !original && e.evidence {
                continue;
            }
            let (id, raw) = if original {
                (e.old, &e.raw)
            } else {
                (e.new, &e.converted)
            };
            if repo.write_object(e.kind, raw).map_err(|_| BAD)? != id {
                return Err(BAD);
            }
        }
        let mut packed = Text::from("# pack-refs with: sorted\n");
        for (name, old) in &self.refs {
            if !original && name == NOTES {
                continue;
            }
            let id = if original { *old } else { self.get(*old)?.new };
            packed.push_str(&f!("{id} {name}\n"));
        }
        write_new_file(&join_path(&repo.git_dir, "packed-refs"), packed.as_bytes())
            .map_err(|_| BAD)?;
        mrml_runtime::write_file(&join_path(&repo.git_dir, "HEAD"), self.head.as_bytes())
            .map_err(|_| BAD)?;
        repo.set_config_value("core", "bare", "true")
            .map_err(|_| BAD)?;
        Ok(repo)
    }
    pub fn check_target(&self, repo: &Repository) -> Result<()> {
        if repo.object_format() != ObjectFormat::Sha256
            || read_file_text_bounded(&join_path(&repo.git_dir, "HEAD"), 1024).map_err(|_| BAD)?
                != self.head
        {
            return Err(BAD);
        }
        let mut expected = Vector::new();
        for (name, old) in &self.refs {
            if name != NOTES {
                let entry = self.get(*old)?;
                if entry.evidence {
                    return Err("converted ref points to archive evidence");
                }
                expected.push((name.clone(), entry.new));
            }
        }
        if roots(repo)? != expected {
            return Err("converted ref inventory mismatch");
        }
        for e in &self.entries {
            if e.evidence {
                continue;
            }
            let obj = repo.read_object(e.new).map_err(|_| BAD)?;
            if obj.kind != e.kind || obj.contents != e.converted {
                return Err("converted object evidence mismatch");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converted_inventory_matches_an_ordinary_branch() {
        let directory = join_path(
            &mrml_runtime::temporary_directory(),
            &f!("mrml-migration-refs-{}", mrml_runtime::process_id()),
        );
        let source =
            Repository::init_with_format(&join_path(&directory, "source"), ObjectFormat::Sha1)
                .unwrap();
        mrml_runtime::write_file(&join_path(&source.worktree, "note"), b"ordinary\n").unwrap();
        source.stage(&[Text::from("note")]).unwrap();
        source
            .commit("ordinary", "MRML", "mrml@example.invalid", 1)
            .unwrap();
        let plan = Plan::read(
            &source,
            &AllowedSigningKey::Ed25519([0; 32]),
            &[0; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES],
        )
        .unwrap();
        let converted = plan
            .materialize(&join_path(&directory, "converted"), false)
            .unwrap();
        plan.check_target(&converted).unwrap();
        drop(converted);
        drop(source);
        mrml_runtime::remove_dir_all(&directory).unwrap();
    }
}
