#![no_std]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code))]

use mrml_error::{Context, Result, anyhow};
use mrml_git::{
    Cli, GitSignatureFormat, HttpsCredentialError, HttpsCredentialProvider, HttpsCredentialScope,
    HttpsRemote, HttpsTransport, LocalCommitVerification, MergeOutcome, NativeChangeKind, ObjectFormat,
    OpenPgpDigestAlgorithm, OpenPgpFingerprint, OpenPgpPublicKey, OpenPgpSigningKey,
    OpenPgpVerificationPolicy, RebaseOutcome, Repository, RepositoryError, ScopedBearerCredential, StatusUntracked, check_ssh,
    fetch_https, fetch_https_authenticated, fetch_ssh, inspect_ssh, parse_public_key_ascii,
    parse_tree_with_format, push_ssh, sign_git_payload_via_interface, validate_positional,
    verify_detached_ascii,
};
#[cfg(target_os = "linux")]
use mrml_git::{
    AuthorizedHybridPair, CapabilityVerifiedProofSigner, CredentialAgentCapability,
    CredentialAgentPeer, HistoryVerificationLimits, LinuxDurableTrustPolicyStore,
    ProtectedSignerCapability, ProtectedSignerPeer, UnixHttpsCredentialProvider,
    UnixProtectedCommitSigningProvider, push_https_protected_authenticated,
};
use mrml_interface_detached_signing_v1::{
    OpenPgpDigestAlgorithm as InterfaceOpenPgpDigestAlgorithm, OpenPgpGitSigningPurpose,
};
use mrml_runtime::{
    File, Text, Vector, join_path, mrml_format as format, mrml_println as println, path_is_file,
    read_file_bounded, read_file_text_bounded, read_stdin_secret_bounded,
};
use mrml_ssh::{
    RsaPrivateKey, SshRemote, encode_rsa_public_key, parse_rsa_private_pem, parse_rsa_public_line,
};
use mrml_terminal_style::Colorize;

const MRML_OPENPGP_FINGERPRINT: &str = "6EE75495B0427A4F3F97BA1C14D70434990F1CA9";
const MRML_OPENPGP_PUBLIC_KEY: &str = "docs/keys/mrml-commit-signing-key.asc";
const MRML_OPENPGP_KEY_NOT_AFTER: u64 = 1_851_111_680;
const MAX_HTTPS_PACK_BYTES: u64 = 1024 * 1024 * 1024;

struct StandardInputBearerProvider {
    token: Vector<u8>,
}

impl StandardInputBearerProvider {
    fn read_pair() -> Result<[Self; 2]> {
        let input = read_stdin_secret_bounded(132)
            .map_err(|_| anyhow!("cannot read two mirror credentials"))?;
        let input = Self { token: input };
        let mut lines = input.token.split(|b| *b == b'\n');
        let credential = |line: Option<&[u8]>| -> Result<Self> {
            let raw =
                line.ok_or_else(|| anyhow!("expected two independently scoped credentials"))?;
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            if raw.len() != 64 || !raw.iter().all(u8::is_ascii_hexdigit) {
                return Err(anyhow!("invalid mirror credential"));
            }
            let mut token = Vector::new();
            token
                .try_extend_from_slice(raw)
                .map_err(|_| anyhow!("credential allocation failed"))?;
            Ok(Self { token })
        };
        let pair = [credential(lines.next())?, credential(lines.next())?];
        if lines.next().is_some_and(|line| !line.is_empty()) || lines.next().is_some() {
            return Err(anyhow!("unexpected additional credential"));
        }
        Ok(pair)
    }

    fn read() -> Result<Self> {
        let mut token = read_stdin_secret_bounded(66)
            .map_err(|_| anyhow!("cannot read bounded HTTPS credential from standard input"))?;
        if token.last() == Some(&b'\n') {
            token.pop();
        }
        if token.last() == Some(&b'\r') {
            token.pop();
        }
        if token.len() != 64 {
            erase_secret(&mut token);
            return Err(anyhow!("HTTPS credential from standard input is invalid"));
        }
        Ok(Self { token })
    }
}

impl HttpsCredentialProvider for StandardInputBearerProvider {
    fn credential(
        &mut self,
        scope: &HttpsCredentialScope,
    ) -> core::result::Result<ScopedBearerCredential, HttpsCredentialError> {
        ScopedBearerCredential::from_provider_token(scope.clone(), &self.token)
    }
}

impl Drop for StandardInputBearerProvider {
    fn drop(&mut self) {
        erase_secret(&mut self.token);
    }
}

mod cadence;
mod eol;

fn discover_public_mirrors(tail: &[Text]) -> Result<()> {
    let urls = match (tail[0].as_str(), tail.len()) {
        ("--discover-public", 1) => return Err(anyhow!("public discovery requires an authorized fresh Tor stream per connection")),
        ("--discover-fixture-public", 3) => [tail[1].as_str(), tail[2].as_str()],
        _ => return Err(anyhow!("invalid discovery arguments")),
    };
    let parse = |url: &str| -> Result<HttpsRemote> {
        let remote = HttpsRemote::parse(url, HttpsTransport::Http2).map_err(|e| anyhow!("{}", e))?;
        if !matches!(remote.host.as_str(), "localhost" | "127.0.0.1") {
            return Err(anyhow!("fixture endpoints require loopback"));
        }
        Ok(remote)
    };
    let remotes = [parse(urls[0])?, parse(urls[1])?];
    if remotes[0] == remotes[1] { return Err(anyhow!("distinct mirror endpoints required")); }
    let mut tips = [None, None];
    for (i, remote) in remotes.iter().enumerate() {
        match remote.list_loopback_mirror_refs("main") {
            Ok(advertisement) => {
                for name in ["refs/heads/main", "refs/notes/mrml-ml-dsa-65-v1"] {
                    if let Some(r) = advertisement.refs.iter().find(|r| r.name == name) {
                        println!("mirror {} {} {}", i+1, name, r.id);
                        if name == "refs/heads/main" { tips[i] = Some(r.id); }
                    } else { println!("mirror {} {} not advertised", i+1, name); }
                }
            }
            Err(e) => println!("mirror {} discovery failed: {}", i+1, e),
        }
    }
    println!("discovery only; signatures unchecked; freshness unknown");
    match tips {
        [Some(a), Some(b)] if a == b => { println!("advertised main tips agree"); Ok(()) }
        [Some(_), Some(_)] => Err(anyhow!("advertised main tips differ")),
        _ => Err(anyhow!("main unavailable")),
    }
}

/// Mirror inputs are explicit. Only the disposable profile permits loopback endpoints.
fn verify_mrml(tail: &[Text]) -> Result<()> {
    use mrml_git::{ObjectId, mailbox};
    if tail.first().is_some_and(|arg| arg == "--discover-public" || arg == "--discover-fixture-public") {
        return discover_public_mirrors(tail);
    }
    require_experimental_ssh()?;
    let (options, tail) = if tail.first().is_some_and(|arg| arg == "--cadence") {
        if tail.len() < 5 {
            return Err(anyhow!(
                "expected --cadence OWNER_RAW_PUBLIC_KEY EXTERNAL_ANCHOR CLOCK followed by mirror arguments"
            ));
        }
        (Some(&tail[1..4]), &tail[4..])
    } else {
        (None, tail)
    };
    if tail.len() != 10 && tail.len() != 12 {
        return Err(anyhow!(
            "expected --mirrors or --fixture-mirrors BASE TIP BRANCH MAILBOX SSH_KEY COMMIT_PQ_KEY LOG_PQ_KEY NEW_STORE_A NEW_STORE_B [URL_A URL_B]"
        ));
    }
    checked_positionals(&tail[1..])?;
    let urls = match (tail[0].as_str(), tail.len()) {
        ("--mirrors", 10) => return Err(anyhow!("public mirror verification requires an authorized fresh Tor stream per connection")),
        ("--fixture-mirrors", 12) => [tail[10].as_str(), tail[11].as_str()],
        _ => return Err(anyhow!("invalid mirror selection")),
    };
    let format = match tail[2].len() {
        40 => ObjectFormat::Sha1,
        64 => ObjectFormat::Sha256,
        _ => return Err(anyhow!("invalid exact tip")),
    };
    let parse =
        |v: &str| ObjectId::parse_for(format, v).ok_or_else(|| anyhow!("invalid exact selection"));
    let tip = parse(&tail[2])?;
    let ssh_pin =
        read_file_text_bounded(&tail[5], 65536).map_err(|_| anyhow!("missing SSH pin"))?;
    let ssh =
        mrml_ssh::AllowedSigningKey::parse(&ssh_pin).map_err(|_| anyhow!("invalid SSH pin"))?;
    let key = |p: &str| -> Result<mailbox::Public> {
        let raw = read_file_bounded(p, mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES)
            .map_err(|_| anyhow!("missing ML-DSA pin"))?;
        raw[..]
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA pin"))
    };
    let pq = key(&tail[6])?;
    let mail = read_file_text_bounded(&tail[4], mailbox::LIMIT)
        .map_err(|_| anyhow!("cannot read mailbox"))?;
    let log_key = key(&tail[7])?;
    let (mail, record) = cadence::split(&mail).map_err(|e| anyhow!("{}", e))?;
    let verified = mailbox::verify(&mail, parse(&tail[1])?, tip, None, &ssh, &pq, &log_key)
        .map_err(|e| anyhow!("{}", e))?;
    let endpoint = |url: &str| {
        let r = HttpsRemote::parse(url, HttpsTransport::Http2).map_err(|e| anyhow!("{}", e))?;
        if tail.len() == 12 && !matches!(r.host.as_str(), "localhost" | "127.0.0.1") {
            return Err(anyhow!("fixture endpoints require loopback"));
        }
        Ok(r)
    };
    let remotes = [endpoint(urls[0])?, endpoint(urls[1])?];
    if remotes[0].host == remotes[1].host
        && remotes[0].port == remotes[1].port
        && remotes[0].repository_path == remotes[1].repository_path
    {
        return Err(anyhow!("distinct mirror endpoints required"));
    }
    let mut providers = StandardInputBearerProvider::read_pair()?;
    let mut lengths = [0; 2];
    for i in 0..2 {
        let path = &tail[8 + i];
        if mrml_runtime::path_exists(path) {
            return Err(anyhow!("new mirror store required"));
        }
        let repo = Repository::init_with_format(path, format).map_err(|e| anyhow!("{}", e))?;
        match mrml_git::fetch_mirror_objects(&repo, &remotes[i], &tail[3], &mut providers[i]) {
            Ok(tips) => match verified.mirror_prefix(&repo, tips, &ssh, &pq) {
                Ok(count) => {
                    lengths[i] = count;
                    for id in &verified.ids[..count] {
                        println!(
                            "mirror {} original {} log and both signatures verified",
                            i + 1,
                            id
                        );
                    }
                }
                Err((id, reason)) => println!("mirror {} commit {}: {}", i + 1, id, reason),
            },
            Err(e) => println!("mirror {}: {}", i + 1, e),
        }
    }
    if lengths != [verified.ids.len(); 2] {
        println!("freshness unknown: incomplete mirror agreement");
    }
    if lengths == [verified.ids.len(); 2] {
        println!("mirrors agree at {}", tip);
        if let Some(options) = options {
            if let Some(record) = record {
                let raw = read_file_bounded(&options[0], 32)
                    .map_err(|_| anyhow!("cannot read cadence owner pin"))?;
                let owner = raw[..]
                    .try_into()
                    .map_err(|_| anyhow!("invalid cadence owner pin"))?;
                let anchor =
                    if options[1] == "none" {
                        None
                    } else {
                        Some(read_file_text_bounded(&options[1], 2048).map_err(|_| {
                            anyhow!("freshness unknown: external anchor unavailable")
                        })?)
                    };
                let now = if options[2] == "system" {
                    mrml_runtime::unix_time_seconds()
                } else if tail[0] == "--fixture-mirrors" {
                    options[2].parse::<u64>().ok()
                } else {
                    return Err(anyhow!(
                        "production verification requires the system UTC clock"
                    ));
                };
                let status = cadence::evaluate(
                    record,
                    anchor.as_deref(),
                    owner,
                    &mail,
                    urls,
                    &tail[3],
                    &verified.ids,
                    now,
                    [ssh_pin.as_bytes(), &pq, &log_key],
                )
                .map_err(|e| anyhow!("cadence verification failed: {}", e))?;
                println!("{}", status);
            } else if options[1] != "none" {
                return Err(anyhow!("cadence verification failed: pinned signed publication absent"));
            } else {
                println!("freshness unknown: signed publication absent");
            }
        } else {
            println!("freshness unknown: no independently anchored publication window");
        }
        Ok(())
    } else if lengths.contains(&0) {
        Err(anyhow!("mirror comparison incomplete"))
    } else if lengths[0] != lengths[1] {
        Err(anyhow!("mirror lag: verified prefixes differ"))
    } else {
        Err(anyhow!("both mirrors behind selected tip"))
    }
}

fn migration_command(args: &[Text]) -> Result<()> {
    use mrml_git::migration::Plan;
    use mrml_runtime::{
        canonical_path, create_new_directory, parent_path, path_exists, rename_file, write_new_file,
    };
    let mode = args.first().map(Text::as_str);
    if !matches!(
        (mode, args.len()),
        (Some("plan"), 4) | (Some("fixture"), 8) | (Some("verify"), 5) | (Some("verify-log"), 9)
    ) {
        return Err(anyhow!(
            "expected migrate-sha256 plan SOURCE SSH PQ | fixture SOURCE NEW_BUNDLE MAP SIGNATURE ATTESTOR SSH PQ | verify BUNDLE ATTESTOR SSH PQ | verify-log BUNDLE ATTESTOR BASE TIP MAIL LOG_KEY SSH PQ"
        ));
    }
    checked_positionals(&args[1..])?;
    let ssh = mrml_ssh::AllowedSigningKey::parse(
        &read_file_text_bounded(&args[args.len() - 2], 65536)
            .map_err(|_| anyhow!("missing SSH pin"))?,
    )
    .map_err(|_| anyhow!("invalid SSH pin"))?;
    let pq = read_file_bounded(
        &args[args.len() - 1],
        mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES,
    )
    .map_err(|_| anyhow!("missing ML-DSA pin"))?;
    let pq = pq[..]
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA pin"))?;
    let open = |path: &str| -> Result<Repository> {
        let repo = Repository::discover(path).map_err(|e| anyhow!("{}", e))?;
        if canonical_path(path).map_err(|_| anyhow!("missing exact repository"))? != repo.worktree {
            return Err(anyhow!("exact repository root required"));
        }
        Ok(repo)
    };
    let verify = matches!(mode, Some("verify" | "verify-log"));
    let published = join_path(&args[1], "verified");
    let source = if verify {
        join_path(&published, "original")
    } else {
        args[1].clone()
    };
    let repo = open(&source)?;
    let plan = Plan::read(&repo, &ssh, pq).map_err(|e| anyhow!("{}", e))?;
    let manifest = plan.manifest().map_err(|e| anyhow!("{}", e))?;
    if mode == Some("plan") {
        println!("{}", manifest.trim_end_matches('\n'));
        return Ok(());
    }
    let (map, sig, key) = if verify {
        (
            join_path(&published, "mapping"),
            join_path(&published, "signature"),
            &args[2],
        )
    } else {
        (args[3].clone(), args[4].clone(), &args[5])
    };
    let supplied =
        read_file_bounded(&map, 2 * 1024 * 1024).map_err(|_| anyhow!("missing bounded mapping"))?;
    if supplied[..] != *manifest.as_bytes() {
        return Err(anyhow!("mapping differs from complete recomputed graph"));
    }
    let raw = read_file_bounded(key, 32)
        .map_err(|_| anyhow!("missing independent migration attestor pin"))?;
    if matches!(&ssh,mrml_ssh::AllowedSigningKey::Ed25519(original) if original[..]==raw[..]) {
        return Err(anyhow!(
            "migration attestor must be separate from original signer"
        ));
    }
    let signature =
        read_file_bounded(&sig, 64).map_err(|_| anyhow!("missing migration attestation"))?;
    if !mrml_crypto::ed25519_verify(
        raw[..]
            .try_into()
            .map_err(|_| anyhow!("invalid attestor key"))?,
        manifest.as_bytes(),
        signature[..]
            .try_into()
            .map_err(|_| anyhow!("invalid attestation encoding"))?,
    ) {
        return Err(anyhow!("migration attestation invalid"));
    }
    if verify {
        plan.check_target(&open(&join_path(&published, "converted"))?)
            .map_err(|e| anyhow!("{}", e))?;
    } else {
        let dest = &args[2];
        let parent =
            parent_path(dest).ok_or_else(|| anyhow!("explicit destination parent required"))?;
        let parent = canonical_path(parent)
            .map_err(|_| anyhow!("existing owner-controlled parent required"))?;
        let leaf = dest.rsplit(['/', '\\']).next().unwrap_or("");
        if !mrml_runtime::path_is_absolute(dest)
            || leaf.is_empty()
            || !leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
            || path_exists(dest)
            || !matches!(
                Repository::discover(&parent),
                Err(mrml_git::RepositoryError::NotRepository)
            )
        {
            return Err(anyhow!(
                "new absolute destination outside a repository required"
            ));
        }
        let dest = join_path(&parent, leaf);
        create_new_directory(&dest).map_err(|_| anyhow!("destination reservation failed"))?;
        let pending = join_path(&dest, "pending");
        create_new_directory(&pending).map_err(|_| anyhow!("cannot reserve staging directory"))?;
        let original = plan
            .materialize(&join_path(&pending, "original"), true)
            .map_err(|e| anyhow!("{}", e))?;
        let target = plan
            .materialize(&join_path(&pending, "converted"), false)
            .map_err(|e| anyhow!("{}", e))?;
        let check = Plan::read(&original, &ssh, pq).map_err(|e| anyhow!("{}", e))?;
        if check.manifest().map_err(|e| anyhow!("{}", e))? != manifest {
            return Err(anyhow!("original evidence archive mismatch"));
        }
        check.check_target(&target).map_err(|e| anyhow!("{}", e))?;
        write_new_file(&join_path(&pending, "mapping"), manifest.as_bytes())
            .and_then(|_| write_new_file(&join_path(&pending, "signature"), &signature))
            .map_err(|_| anyhow!("cannot store signed mapping"))?;
        drop(original);
        drop(target);
        rename_file(&pending, &join_path(&dest, "verified"))
            .map_err(|_| anyhow!("bundle publication failed"))?;
    }
    if mode == Some("verify-log") {
        let parse = |s: &str| {
            mrml_git::ObjectId::parse(s).ok_or_else(|| anyhow!("exact original SHA-1 ID required"))
        };
        let tip = parse(&args[4])?;
        let mail = read_file_text_bounded(&args[5], mrml_git::mailbox::LIMIT)
            .map_err(|_| anyhow!("missing signed mailbox"))?;
        let log = read_file_bounded(&args[6], mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES)
            .map_err(|_| anyhow!("missing log key"))?;
        let checked = mrml_git::mailbox::verify(
            &mail,
            parse(&args[3])?,
            tip,
            None,
            &ssh,
            pq,
            log[..].try_into().map_err(|_| anyhow!("invalid log key"))?,
        )
        .map_err(|e| anyhow!("{}", e))?;
        let notes = repo
            .resolve_revision("refs/notes/mrml-ml-dsa-65-v1")
            .map_err(|_| anyhow!("archive missing proof ref"))?;
        checked
            .mirror_prefix(&repo, [tip, notes], &ssh, pq)
            .map_err(|(id, e)| anyhow!("{} {}", id, e))?;
        for id in &checked.ids {
            println!(
                "original {} signatures and signed log verified; mapped unsigned {}",
                id,
                plan.rewritten_commit(*id).map_err(|e| anyhow!("{}", e))?
            );
        }
    }
    println!(
        "verified fixture migration attestation and original archive; rewritten SHA-256 commits unsigned"
    );
    Ok(())
}

fn mailbox_command(command:&str, tail:&[Text], location:Option<&str>)->Result<()>{
    use mrml_git::mailbox;
    require_experimental_ssh()?;
    let export=command=="format-patch";let apply=command=="am";
    let disposable=apply && tail.first().is_some_and(|v|v=="--disposable-unsigned");
    if tail.len()!=8 || (!disposable && tail[0]!="--verified") { return Err(anyhow!("expected --verified BASE TIP SELECTOR MAILBOX SSH_KEY COMMIT_PQ_KEY LOG_PQ_KEY (export selector is a seal file; import selector is a new branch)")); }
    checked_positionals(&tail[1..])?;
    let format=match tail[2].len(){40=>ObjectFormat::Sha1,64=>ObjectFormat::Sha256,_=>return Err(anyhow!("exact tip required"))};
    let parse=|text:&str|mrml_git::ObjectId::parse_for(format,text).ok_or_else(||anyhow!("exact object ID required"));
    let base=parse(&tail[1])?;let tip=parse(&tail[2])?;
    let ssh=mrml_ssh::AllowedSigningKey::parse(&read_file_text_bounded(&tail[5],65536).map_err(|_|anyhow!("missing trusted SSH key"))?).map_err(|_|anyhow!("invalid trusted SSH key"))?;
    let key=|path:&str|->Result<mailbox::Public>{
        let bytes=read_file_bounded(path,mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES).map_err(|_|anyhow!("missing trusted ML-DSA key"))?;
        bytes[..].try_into().map_err(|_|anyhow!("invalid ML-DSA key size"))
    };
    let pq=key(&tail[6])?;let authority=key(&tail[7])?;
    if export{
        let repo=native_repository(location)?;
        let body=mailbox::prepare(&repo,base,tip,&ssh,&pq).map_err(|e|anyhow!("{}",e))?;
        let sig=read_file_bounded(&tail[3],mrml_crypto::ML_DSA_65_SIGNATURE_BYTES).map_err(|_|anyhow!("missing separately authorized mailbox attestation"))?;
        let mail=mailbox::seal(&body,&sig,&authority).map_err(|e|anyhow!("{}",e))?;
        let mut dest=File::create_new(&tail[4]).map_err(|_|anyhow!("new output file required"))?;
        dest.write_all(mail.as_bytes()).and_then(|_|dest.sync()).map_err(|_|anyhow!("mailbox output incomplete"))?;
        return Ok(());
    }
    let mail=read_file_text_bounded(&tail[4],mailbox::LIMIT).map_err(|_|anyhow!("missing or oversized mailbox"))?;
    let selected=if apply||tail[3]=="all"{None}else{Some(parse(&tail[3])?)};
    let verified=mailbox::verify(&mail,base,tip,selected,&ssh,&pq,&authority).map_err(|e|anyhow!("{}",e))?;
    for id in &verified.ids{if selected.is_none()||selected==Some(*id){println!("original {} Ed25519 verified; ML-DSA-65 verified; authenticated mailbox log and patch verified",id);}}
    if apply {
        if !disposable {
            return Err(anyhow!("originals verified; import requires fresh authorized dual signatures; destination untouched"));
        }
        let path=location.ok_or_else(||anyhow!("disposable import requires -C NEW_DIRECTORY"))?;
        if mrml_runtime::path_exists(path) || !base.is_zero() {
            return Err(anyhow!("disposable unsigned import requires a new directory and a root series"));
        }
        let repo=Repository::init_with_format(path,format).map_err(|e|anyhow!("{}",e))?;
        let new=verified.import(&repo,&tail[3]).map_err(|e|anyhow!("{}",e))?;
        println!("DISPOSABLE INTEROPERABILITY ONLY: reconstructed commits are unsigned; tip {} on {}",new,tail[3]);
    }
    Ok(())
}

fn native_repository(repository: Option<&str>) -> Result<Repository> {
    Repository::discover(repository.unwrap_or(".")).map_err(|error| anyhow!("{}", error))
}

fn native_dashboard(repository: Option<&str>) -> Result<()> {
    let status = Repository::status_snapshot(repository.unwrap_or("."))
        .map_err(|error| anyhow!("{}", error))?;
    let branch = status.branch.unwrap_or_else(|| "detached HEAD".into());
    let head = status.head;
    let changes = status.changes;
    println!("{}", "MRML GIT · NATIVE STATUS".bright_cyan().bold());
    println!("  {}   {}", "root".dimmed(), status.worktree);
    println!("  {} {}", "branch".dimmed(), branch.magenta().bold());
    if let Some(id) = head {
        println!("  {}   {}", "head".dimmed(), id);
    } else {
        println!("  {}   no commits yet", "head".dimmed());
    }
    if let Some((upstream, ahead, behind)) = status.upstream {
        println!(
            "  {} {}  {} ahead  {} behind",
            "track".dimmed(),
            upstream,
            ahead,
            behind
        );
    } else {
        println!("  {} {}", "track".dimmed(), "no upstream".yellow());
    }
    if changes.is_empty() {
        println!("  {}", "clean — index matches working tree".green());
    }
    for change in changes {
        let label = match change.kind {
            NativeChangeKind::Modified => "modified".yellow(),
            NativeChangeKind::Deleted => "deleted".red(),
            NativeChangeKind::Untracked => "untracked".bright_cyan(),
        };
        let lane = match (change.staged, change.unstaged) {
            (true, true) => "staged+worktree",
            (true, false) => "staged",
            (false, true) => "worktree",
            (false, false) => "",
        };
        println!("  {:9} {:15} {}", label, lane.dimmed(), change.path);
    }
    Ok(())
}

fn help() {
    println!("{}\n", "MRML GIT".bright_cyan().bold());
    for usage in [
        "[-C PATH] [status]",
        "[-C PATH] doctor",
        "[-C PATH] publish-dual <remote> <branch> <commit> <expected-branch> <expected-notes> <trusted-ssh-signers> <trusted-ml-dsa65-public-key>",
        "[-C PATH] fetch-dual <remote> <branch> <trusted-ssh-signers> <trusted-ml-dsa65-public-key>",
        "verify-mrml --mirrors BASE TIP BRANCH MAILBOX SSH_KEY COMMIT_PQ_KEY LOG_PQ_KEY NEW_STORE_A NEW_STORE_B",
        "[-C PATH] verify-dual [--all] <revision> <trusted-ssh-signers> <trusted-ml-dsa65-public-key>",
        "[-C PATH] verify-commit --mrml-guide-p521 FULL_COMMIT_ID",
        "[-C PATH] init [--object-format=sha1|--object-format=sha256] [path]",
        "[-C PATH] clone <url> [path]",
        "[-C PATH] log [count]",
        "[-C PATH] log --oneline --decorate {-20|--max-count=N}",
        "[-C PATH] log {--format=%s|--format=%H%x09%s} --max-count=N [--first-parent] [-z] [refs/heads/BRANCH]",
        "[-C PATH] diff [--staged] [path]...",
        "[-C PATH] diff --cached --raw --no-abbrev {--no-renames|--find-renames=100%} [-z] [-- PATH...]",
        "[-C PATH] diff --cached --name-only {--no-renames|--find-renames=100%} [-z] [-- PATH...]",
        "[-C PATH] diff --cached --name-status {--no-renames|--find-renames=100%} [-z] [-- PATH...]",
        "[-C PATH] diff {--name-only|--name-status} --no-renames [-z] FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID",
        "[-C PATH] diff {--name-only|--name-status} --no-renames --diff-filter=<A/D/M letters> [-z] FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID",
        "[-C PATH] diff {--name-only|--name-status} --no-renames [-z] FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID -- PATH",
        "[-C PATH] diff --cached --shortstat {--no-renames|--find-renames=100%} [-- PATH...]",
        "[-C PATH] diff --cached --numstat [-z] --no-renames [-- PATH...]",
        "[-C PATH] diff --cached --numstat [-z] --find-renames=100% [-- PATH...]",
        "[-C PATH] diff --cached --summary {--no-renames|--find-renames=100%} [-- PATH...]",
        "[-C PATH] diff --cached --stat --summary {--no-renames|--find-renames=100%} [--stat-width=N] [--stat-name-width=N] [--stat-count=N] [-- PATH...]",
        "[-C PATH] diff-ref <revision> [path]...",
        "[-C PATH] show [revision]",
        "[-C PATH] show --name-only --format= --no-renames [-z] FULL_COMMIT_ID",
        "[-C PATH] show {--name-only|--name-status} --format= --no-renames --diff-merges=first-parent [-z] FULL_COMMIT_ID",
        "[-C PATH] show --name-status --format= --find-renames=100% [-z] FULL_COMMIT_ID",
        "[-C PATH] history <path>",
        "[-C PATH] blame <path>",
        "[-C PATH] conflicts",
        "[-C PATH] branch [new-name]",
        #[cfg(windows)]
        "[-C PATH] status --porcelain=v1 [--branch] [-z] [--untracked-files=no|normal|all]",
        "[-C PATH] status --porcelain=v1 [-z] --untracked-files=no -- PATH",
        "[-C PATH] status --short --branch -z [--untracked-files=no|normal|all]",
        "[-C PATH] status --porcelain=v2 [--branch [--show-stash]] [-z] [--untracked-files=no|normal|all]",
        "[-C PATH] status --porcelain=v2 -z [--no-renames|--find-renames=100%] [--branch] [--untracked-files=no|normal|all]",
        "[-C PATH] status --porcelain=v2 --branch --no-ahead-behind [--find-renames=100%|--show-stash] [-z] [--untracked-files=no|normal|all]",
        "[-C PATH] worktree list --porcelain",
        "[-C PATH] branch-delete <name>",
        "[-C PATH] switch <name>",
        "[-C PATH] upstream <remote/branch>",
        "[-C PATH] publish <remote> <branch>",
        "[-C PATH] merge <branch>",
        "[-C PATH] rebase <branch>",
        "[-C PATH] cherry-pick <revision>",
        "[-C PATH] operation-abort <merge|rebase|cherry-pick>",
        "[-C PATH] stage <path>...",
        "[-C PATH] unstage <path>...",
        "[-C PATH] restore <path>...",
        "[-C PATH] commit [--sign] <message>",
        #[cfg(windows)]
        "[-C PATH] commit --verified-dual <branch> <signed-commit> <trusted-ssh-signers> <trusted-ml-dsa65-public-key>",
        "[-C PATH] fetch [remote]",
        "[-C PATH] pull [remote] [branch]",
        "[-C PATH] push [remote] [branch]",
        "[-C PATH] remote",
        "[-C PATH] ssh <add|set|auth|info|check> ...",
        "[-C PATH] signing configure-openpgp <seed> [public-key [primary-fingerprint [sha256|sha384|sha512]]]",
        "[-C PATH] signing <configure|auto|status|off|verify|verify-tag> ...",
        "[-C PATH] notes --ref=mrml-ml-dsa-65-v1 list <exact-commit-id>",
        "[-C PATH] tag [name] | tag --list [pattern...]",
        "[-C PATH] merge-base <full-commit-id> <full-commit-id>",
        "[-C PATH] merge-base --is-ancestor <full-commit-id> <full-commit-id>",
        "[-C PATH] rev-list --count --max-count=N <full-commit-id>",
        "[-C PATH] rev-list --count --first-parent [--max-count=N] <full-commit-id>",
        "[-C PATH] rev-list --first-parent --max-count=N <full-commit-id>",
        "[-C PATH] symbolic-ref [--short] [-q] HEAD",
        "[-C PATH] rev-parse [--verify] [--quiet|-q] --abbrev-ref[=strict|loose] HEAD",
        "[-C PATH] rev-parse --verify <full-object-id>^{tree|blob|object}",
        "[-C PATH] rev-parse --verify <full-object-id>^{}",
        "[-C PATH] rev-parse --verify [--quiet|-q] <exact-local-ref>",
        "[-C PATH] rev-parse [--path-format=absolute|relative] --git-dir",
        "[-C PATH] rev-parse [--path-format=absolute|relative] --git-path <HEAD|index|logs/HEAD|ORIG_HEAD|MERGE_HEAD|MERGE_MSG|MERGE_MODE|CHERRY_PICK_HEAD|REVERT_HEAD|sequencer|config|objects|refs|packed-refs|shallow|info/exclude>",
        "[-C PATH] rev-parse [--path-format=absolute|relative] --git-common-dir",
        "[-C PATH] rev-parse [--path-format=absolute|relative] PATH-QUERY [--path-format=absolute|relative] PATH-QUERY",
        "  PATH-QUERY pair: one common and one private directory query, with at least one format",
        "[-C PATH] rev-parse <--show-prefix|--show-cdup|--is-inside-work-tree>",
        "[-C PATH] rev-parse --is-inside-work-tree --show-prefix (either order)",
        "[-C PATH] rev-parse [--path-format=absolute|relative] --show-toplevel",
        "[-C PATH] rev-parse --show-toplevel --show-prefix (either order)",
        "-C ABSOLUTE -C SUBDIRECTORY rev-parse --show-toplevel --show-prefix (either order)",
        "  One empty -C is also accepted before or after an absolute -C for this pair.",
        "[-C PATH] rev-parse <--is-bare-repository|--is-inside-git-dir>",
        "[-C PATH] rev-parse --is-bare-repository --is-inside-work-tree (either order, worktrees only)",
        "[-C PATH] rev-parse --show-object-format[=storage|input|output]",
        "[-C PATH] rev-parse --show-ref-format",
        "[-C PATH] rev-parse --is-shallow-repository",
        "[-C PATH] rev-parse [--verify] --short[=N] [--quiet|-q] [--end-of-options] <revision>",
        "[-C PATH] ls-files [--cached] [--stage] [-z]",
        "[-C PATH] ls-files --stage -z -- PATH",
        "[-C PATH] for-each-ref \"--format=%(refname) %(objectname)\" [--count=N|--count N] [refs/PREFIX ...]",
        "[-C PATH] for-each-ref --format=%(refname) [--count=N|--count N] [refs/PREFIX ...]",
        "[-C PATH] for-each-ref \"--format=%(refname) %(objectname) %(objecttype)\" [--count=N|--count N] [refs/PREFIX ...]",
        "[-C PATH] show-ref --verify [--hash[=N]|-s[N]] [--abbrev[=N]] [--dereference|-d] [--quiet|-q] [--] <exact-local-ref>...",
        "[-C PATH] show-ref --exists [--] <exact-local-ref>",
        "[-C PATH] show-ref --exclude-existing[=<prefix>]",
        "[-C PATH] show-ref [--branches] [--tags] [-q|--quiet]",
        "[-C PATH] ls-tree <full-tree-id> -- NAME...",
        "[-C PATH] ls-tree -d [--name-only|--object-only|--long|-l] [-z] <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree -z <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree --name-only [-z] <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree --object-only <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree --object-only -z <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree {--long|-l} <full-tree-id> [-- NAME...]",
        "[-C PATH] ls-tree {--long|-l} -z <full-tree-id> [-- NAME...]",
        "[-C PATH] cat-file -e <full-object-id>",
        #[cfg(any(windows, target_os = "linux"))]
        "[-C PATH] cat-file --batch-check [-Z]  (full local object IDs on stdin)",
        "[-C PATH] cat-file \"--batch-check=%(objecttype) %(objectsize)\"",
        #[cfg(any(windows, target_os = "linux"))]
        "[-C PATH] cat-file --batch [-Z]  (full local object IDs on stdin, raw bytes)",
        #[cfg(any(windows, target_os = "linux"))]
        "[-C PATH] cat-file --batch-command [-Z]  (info or contents and a full local ID per request)",
        "[-C PATH] cat-file blob <full-blob-id>",
        "[-C PATH] tag-sign <name> <message>",
        "[-C PATH] stash [list|push [message]|pop]",
    ] {
        println!("  mrml-git {}", usage);
    }
    #[cfg(any(windows, target_os = "linux"))]
    println!(
        "\nBatch cat-file accepts up to 64 requests with full local SHA-1 or SHA-256 IDs. LF is the default. Where offered, -Z uses NUL for input and output framing.\nBatch-check output is limited to 6,144 bytes per call. --batch and --batch-command cap framed output at 4 MiB per call and raw payloads at 1 MiB per object."
    );
    println!(
        "\nPulls are fast-forward only. Native SSH is experimental and disabled unless MRML_GIT_EXPERIMENTAL_SSH=1; HTTPS is the production transport. Private-key files are disabled by default and accepted only by the explicit development provider with MRML_GIT_DEVELOPMENT_KEY_FILES=1; production uses narrow signer and credential providers. Capability-authorized isolated service routing remains planned. Fetch and clone install advertised branch references only; tag references are not installed. No command invokes host Git, GnuPG, or OpenSSH."
    );
}

fn is_rev_parse_short(args: &[Text]) -> bool {
    args.iter()
        .take_while(|arg| *arg != "--end-of-options" && *arg != "--")
        .any(|arg| arg == "--short" || arg.starts_with("--short="))
}

fn rev_parse_missing(quiet: bool) -> ! {
    if quiet {
        mrml_runtime::exit_process(1);
    }
    let _ = mrml_runtime::write_stderr(format_args!("fatal: Needed a single revision\n"));
    mrml_runtime::exit_process(128);
}

fn rev_parse_short(repository: Option<&str>, args: &[Text]) -> Result<()> {
    let mut options = true;
    let mut quiet = false;
    let mut minimum = None;
    let mut revision = None;
    let mut multiple = false;
    for arg in args {
        if options && arg.starts_with('-') {
            match arg.as_str() {
                "--end-of-options" => options = false,
                "--verify" => {}
                "--quiet" | "-q" => quiet = true,
                "--short" => minimum = None,
                option => {
                    let value = option.strip_prefix("--short=")
                        .ok_or_else(|| anyhow!("unsupported rev-parse --short option {}", option))?;
                    minimum = Some(value.parse::<usize>()
                        .map_err(|_| anyhow!("rev-parse --short requires a nonnegative length"))?);
                }
            }
        } else {
            multiple |= revision.replace(arg).is_some();
        }
    }
    let Some(revision) = revision.filter(|_| !multiple) else {
        rev_parse_missing(quiet);
    };
    checked_positionals(core::slice::from_ref(revision))?;
    match Repository::verified_short_revision_at(repository.unwrap_or("."), revision, minimum) {
        Ok(id) => println!("{}", id),
        Err(mrml_git::RepositoryError::ReferenceMissing) => rev_parse_missing(quiet),
        Err(error) => return Err(anyhow!("{}", error)),
    }
    Ok(())
}

fn is_show_ref_verification(args: &[Text]) -> bool {
    args.iter().take_while(|arg| *arg != "--").any(|arg| arg == "--verify")
}

fn parse_show_ref_abbreviation(
    arg: &str,
    hash_only: &mut bool,
    abbreviation: &mut Option<usize>,
) -> Result<bool> {
    if arg == "--abbrev" {
        *abbreviation = Some(0);
        return Ok(true);
    }
    let length = if let Some(value) = arg.strip_prefix("--abbrev=") {
        value
    } else if let Some(value) = arg.strip_prefix("--hash=").or_else(|| arg.strip_prefix("-s")) {
        *hash_only = true;
        value
    } else {
        return Ok(false);
    };
    let length = length.parse::<usize>()
        .map_err(|_| anyhow!("show-ref abbreviation requires a nonnegative length"))?;
    *abbreviation = (length > 0).then_some(length);
    Ok(true)
}

fn show_ref_verify(repository: Option<&str>, args: &[Text]) -> Result<()> {
    let mut dereference = false;
    let mut quiet = false;
    let mut hash_only = false;
    let mut abbreviation = None;
    let mut options = true;
    let mut references = Vector::new();
    for arg in args {
        if options && arg.starts_with('-') {
            match arg.as_str() {
                "--" => options = false,
                // Listing filters have no effect when an exact ref is selected.
                "--verify" | "--head" | "--branches" | "--heads" | "--tags" => {}
                "-d" | "--dereference" => dereference = true,
                "-q" | "--quiet" => quiet = true,
                "-s" | "--hash" => hash_only = true,
                _ => {
                    if !parse_show_ref_abbreviation(arg, &mut hash_only, &mut abbreviation)? {
                        return Err(anyhow!("unsupported show-ref --verify option {}", arg));
                    }
                }
            }
        } else {
            if references.len() >= 64 {
                return Err(anyhow!("show-ref --verify expects at most 64 exact local refs"));
            }
            references.push(arg.as_str());
        }
    }
    if references.is_empty() {
        let _ = mrml_runtime::write_stderr(format_args!("fatal: --verify requires a reference\n"));
        mrml_runtime::exit_process(128);
    }
    let missing = Repository::show_ref_verification(
        repository.unwrap_or("."),
        &references,
        dereference && !quiet,
        if quiet { None } else { abbreviation },
        |reference, id, peeled| {
            if !quiet {
                if hash_only {
                    println!("{}", id);
                } else {
                    println!("{} {}", id, reference);
                }
                if let Some(peeled) = peeled {
                    println!("{} {}^{{}}", peeled, reference);
                }
            }
        },
    ).map_err(|error| anyhow!("{}", error))?;
    if let Some(reference) = missing {
        if quiet {
            mrml_runtime::exit_process(1);
        }
        let _ = mrml_runtime::write_stderr(format_args!("fatal: '{}' - not a valid ref\n", reference));
        mrml_runtime::exit_process(128);
    }
    Ok(())
}

fn show_ref_listing(repository: Option<&str>, args: &[Text]) -> Result<()> {
    let mut quiet = false;
    let mut head = false;
    let mut branches = false;
    let mut tags = false;
    let mut dereference = false;
    let mut hash_only = false;
    let mut abbreviation = None;
    let mut options = true;
    let mut patterns = Vector::new();
    for arg in args {
        if options && arg.starts_with('-') {
            match arg.as_str() {
                "--" => options = false,
                "--head" => head = true,
                "-q" | "--quiet" => quiet = true,
                "--branches" | "--heads" => branches = true,
                "--tags" => tags = true,
                "-d" | "--dereference" => dereference = true,
                "-s" | "--hash" => hash_only = true,
                _ => {
                    if !parse_show_ref_abbreviation(arg, &mut hash_only, &mut abbreviation)? {
                        return Err(anyhow!("unsupported show-ref listing option {}", arg));
                    }
                }
            }
        } else {
            if patterns.len() >= 64 || arg.len() > 4096 {
                return Err(anyhow!("show-ref listing pattern limit exceeded"));
            }
            patterns.push(arg.as_str());
        }
    }

    let rows = Repository::show_ref_listing(repository.unwrap_or("."), head, dereference, abbreviation, |name| {
        ((!branches && !tags)
            || branches && name.starts_with("refs/heads/")
            || tags && name.starts_with("refs/tags/"))
            && (patterns.is_empty() || patterns.iter().any(|pattern| {
                name.strip_suffix(*pattern).is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
            }))
    }).map_err(|error| anyhow!("{}", error))?;
    if rows.is_empty() {
        mrml_runtime::exit_process(1);
    }
    if quiet {
        return Ok(());
    }
    for (name, id, peeled) in rows {
        if hash_only {
            println!("{}", id);
        } else {
            println!("{} {}", id, name);
        }
        if let Some(peeled) = peeled {
            println!("{} {}^{{}}", peeled, name);
        }
    }
    Ok(())
}

fn show_ref_exclude_existing(repository: Option<&str>, prefix: &str) -> Result<()> {
    let input = mrml_runtime::read_stdin_to_end_bounded(1024 * 1024).map_err(|error| match error {
        mrml_runtime::StdinError::TooLarge => anyhow!("show-ref --exclude-existing input exceeds 1 MiB"),
        _ => anyhow!("could not read ref records from stdin: {:?}", error),
    })?;
    let mut lines = Vector::new();
    let mut references = Vector::new();
    for (index, line) in input.split_terminator('\n').enumerate() {
        if index >= 1024 || line.len() > 8192 {
            return Err(anyhow!("show-ref --exclude-existing input exceeds its record limits"));
        }
        let line = line.strip_suffix("^{}").unwrap_or(line);
        let reference = line.rsplit(|ch: char| ch.is_ascii_whitespace()).next().unwrap_or("");
        if !reference.starts_with(prefix) {
            continue;
        }
        if !Repository::is_fully_qualified_ref(reference) {
            let _ = mrml_runtime::write_stderr(format_args!("warning: ref '{}' ignored\n", reference));
            continue;
        }
        lines.push(line);
        references.push(reference);
    }
    let existing = Repository::reference_records_exist_at(repository.unwrap_or("."), &references)
        .map_err(|error| anyhow!("{}", error))?;
    for (line, exists) in lines.into_iter().zip(existing) {
        if !exists {
            println!("{}", line);
        }
    }
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn cat_file_batch(repository: Option<&str>, include_payload: bool, nul: bool) -> Result<()> {
    cat_file_batch_with_format(repository, include_payload, nul, false)
}

#[cfg(any(windows, target_os = "linux"))]
fn cat_file_batch_with_format(
    repository: Option<&str>, include_payload: bool, nul: bool, type_size: bool,
) -> Result<()> {
    const MAX_ID_BYTES: usize = 64;
    const MAX_RECORDS: usize = Repository::EXACT_OBJECT_BATCH_LIMIT;
    const MAX_OUTPUT: usize = MAX_RECORDS * 96;

    check_exact_graph_query_environment()?;
    let input = mrml_runtime::read_stdin_to_end_bounded(MAX_RECORDS * (MAX_ID_BYTES + 1))
        .map_err(|error| anyhow!("could not read bounded cat-file batch stdin: {:?}", error))?;
    let option = if include_payload { "--batch" } else { "--batch-check" };
    let terminator = if nul { '\0' } else { '\n' };
    if !input.is_empty() && !input.ends_with(terminator) {
        let framing = if nul { "NUL" } else { "LF" };
        return Err(anyhow!("cat-file {} requires {}-terminated object IDs", option, framing));
    }
    let mut lines = Vector::new();
    for line in input.split_terminator(terminator) {
        if lines.len() == MAX_RECORDS || line.is_empty() || line.len() > MAX_ID_BYTES {
            return Err(anyhow!("cat-file {} input exceeds its record limits", option));
        }
        lines.push(line);
    }

    if include_payload {
        let output = Repository::exact_object_batch_bytes_at(repository.unwrap_or("."), &lines, nul)
            .map_err(|error| anyhow!("{}", error))?;
        if !output.is_empty() && !mrml_runtime::write_stdout_bytes(&output) {
            return Err(anyhow!("cat-file --batch output incomplete"));
        }
        return Ok(());
    }

    let rows = Repository::exact_object_metadata_at(repository.unwrap_or("."), &lines)
        .map_err(|error| anyhow!("{}", error))?;
    let mut output = Text::new();
    for (line, (id, metadata)) in lines.into_iter().zip(rows) {
        let row = match metadata {
            Some((kind, size)) if type_size => format!("{} {size}{terminator}", kind.name()),
            Some((kind, size)) => format!("{id} {} {size}{terminator}", kind.name()),
            None => format!("{line} missing{terminator}"),
        };
        if row.len() > MAX_OUTPUT.saturating_sub(output.len()) {
            return Err(anyhow!("cat-file --batch-check output exceeds its byte limit"));
        }
        output.try_push_str(&row)
            .map_err(|_| anyhow!("cat-file --batch-check output allocation failed"))?;
    }
    if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
        return Err(anyhow!("cat-file --batch-check output incomplete"));
    }
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn cat_file_batch_command(repository: Option<&str>, nul: bool) -> Result<()> {
    const MAX_RECORDS: usize = Repository::EXACT_OBJECT_BATCH_LIMIT;
    const MAX_ID_BYTES: usize = 64;
    const MAX_REQUEST_BYTES: usize = "contents ".len() + MAX_ID_BYTES + 1;

    check_exact_graph_query_environment()?;
    let input = mrml_runtime::read_stdin_to_end_bounded(MAX_RECORDS * MAX_REQUEST_BYTES)
        .map_err(|error| anyhow!("could not read bounded cat-file --batch-command stdin: {:?}", error))?;
    let terminator = if nul { '\0' } else { '\n' };
    if !input.is_empty() && !input.ends_with(terminator) {
        let framing = if nul { "NUL" } else { "LF" };
        return Err(anyhow!("cat-file --batch-command requires {}-terminated requests", framing));
    }
    let mut revisions = Vector::new();
    let mut contents = Vector::new();
    for line in input.split_terminator(terminator) {
        let (command, id) = line.split_once(' ')
            .ok_or_else(|| anyhow!("expected info or contents followed by a full local object ID"))?;
        if revisions.len() == MAX_RECORDS || id.is_empty() || id.len() > MAX_ID_BYTES {
            return Err(anyhow!("cat-file --batch-command input exceeds its record limits"));
        }
        contents.push(match command {
            "info" => false,
            "contents" => true,
            _ => return Err(anyhow!("unsupported cat-file --batch-command request")),
        });
        revisions.push(id);
    }
    let output = Repository::exact_object_batch_commands_framed_at(
        repository.unwrap_or("."), &revisions, &contents, nul,
    )
        .map_err(|error| anyhow!("{}", error))?;
    if !output.is_empty() && !mrml_runtime::write_stdout_bytes(&output) {
        return Err(anyhow!("cat-file --batch-command output incomplete"));
    }
    Ok(())
}

fn require_arguments<'a>(command: &str, arguments: &'a [Text]) -> Result<&'a [Text]> {
    if arguments.is_empty() {
        Err(anyhow!("{} requires at least one argument", command))
    } else {
        Ok(arguments)
    }
}

fn join_words(words: &[Text]) -> Text {
    let mut output = Text::new();
    for (index, word) in words.iter().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push_str(word);
    }
    output
}

fn tag_pattern_matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut token, mut byte) = (0, 0);
    let mut star = None;
    while byte < name.len() {
        match pattern.get(token) {
            Some(b'*') => {
                token += 1;
                star = Some((token, byte));
            }
            Some(&value) if value == b'?' || value == name[byte] => {
                token += 1;
                byte += 1;
            }
            _ => {
                let Some((after_star, previous_end)) = star else {
                    return false;
                };
                byte = previous_end + 1;
                token = after_star;
                star = Some((after_star, byte));
            }
        }
    }
    pattern[token..].iter().all(|&value| value == b'*')
}

fn checked_positionals(values: &[Text]) -> Result<&[Text]> {
    validate_positional(values).map_err(|error| anyhow!("{}", error))?;
    Ok(values)
}

fn experimental_ssh_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

fn require_experimental_ssh() -> Result<()> {
    if experimental_ssh_enabled(
        mrml_runtime::environment_variable("MRML_GIT_EXPERIMENTAL_SSH").as_deref(),
    ) {
        Ok(())
    } else {
        Err(anyhow!(
            "SSH is experimental and disabled; use HTTPS or explicitly set MRML_GIT_EXPERIMENTAL_SSH=1"
        ))
    }
}

fn parse_pull_arguments(arguments: &[Text]) -> Result<(&str, Option<&str>)> {
    let positionals = if arguments.first().is_some_and(|value| value == "--ff-only") {
        &arguments[1..]
    } else {
        arguments
    };
    if positionals.len() > 2 {
        return Err(anyhow!("pull accepts only [--ff-only] [remote] [branch]"));
    }
    checked_positionals(positionals)?;
    Ok((
        positionals.first().map(Text::as_str).unwrap_or("origin"),
        positionals.get(1).map(Text::as_str),
    ))
}

fn ssh_remote(repository: Option<&str>, name: &str) -> Result<(Text, SshRemote)> {
    require_experimental_ssh()?;
    let url = native_repository(repository)?
        .remotes()
        .map_err(|error| anyhow!("{}", error))?
        .into_iter()
        .find(|(remote, _)| remote == name)
        .map(|(_, url)| url)
        .ok_or_else(|| anyhow!("remote '{}' does not exist", name))?;
    let parsed =
        SshRemote::parse(&url).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
    Ok((url, parsed))
}

fn remote_url(repository: &Repository, name: &str) -> Result<Text> {
    repository
        .remotes()
        .map_err(|error| anyhow!("{}", error))?
        .into_iter()
        .find(|(remote, _)| remote == name)
        .map(|(_, url)| url)
        .ok_or_else(|| anyhow!("remote '{}' does not exist", name))
}

fn parse_https_transport(value: Option<&str>) -> Result<HttpsTransport> {
    match value {
        None | Some("h2") => Ok(HttpsTransport::Http2),
        Some("h3-v2") => Ok(HttpsTransport::Http3V2),
        Some(_) => Err(anyhow!("unsupported native HTTPS transport")),
    }
}

fn repository_https_transport(repository: &Repository) -> Result<HttpsTransport> {
    let configured = repository
        .config_value("http", "transport")
        .map_err(|error| anyhow!("{}", error))?;
    parse_https_transport(configured.as_deref())
}

fn repository_https_provider(repository: &Repository) -> Result<Option<Text>> {
    let provider = repository
        .config_value("http", "credentialProvider")
        .map_err(|error| anyhow!("{}", error))?;
    match provider.as_deref() {
        None => Ok(None),
        Some("standard-input" | "unix-v1") => Ok(provider),
        Some(_) => Err(anyhow!("HTTPS credential provider is unavailable")),
    }
}

#[cfg(target_os = "linux")]
fn credential_agent(repository: &Repository) -> Result<UnixHttpsCredentialProvider> {
    credential_agent_with(|name| {
        repository
            .config_value("http", name)
            .map_err(|error| anyhow!("{}", error))?
            .ok_or_else(|| anyhow!("HTTPS credential agent configuration is incomplete"))
    })
}

#[cfg(target_os = "linux")]
fn credential_agent_with(required: impl Fn(&str) -> Result<Text>) -> Result<UnixHttpsCredentialProvider> {
    let socket = required("credentialSocket")?;
    let capability_path = required("credentialCapabilityFile")?;
    let uid = required("credentialUid")?
        .parse()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| anyhow!("HTTPS credential agent UID is invalid"))?;
    let gid = required("credentialGid")?
        .parse()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| anyhow!("HTTPS credential agent GID is invalid"))?;
    let generation = required("credentialGeneration")?
        .parse()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| anyhow!("HTTPS credential generation is invalid"))?;
    let mut bytes = load_protected_secret(&capability_path, 32)?;
    let mut capability = [0; 32];
    capability.copy_from_slice(&bytes);
    erase_secret(&mut bytes);
    let provider = UnixHttpsCredentialProvider::new(
        &socket,
        CredentialAgentPeer { uid, gid },
        CredentialAgentCapability::new(capability)
            .map_err(|_| anyhow!("HTTPS credential agent capability is invalid"))?,
        generation,
    )
    .map_err(|_| anyhow!("HTTPS credential agent configuration is invalid"));
    erase_secret(&mut capability);
    provider
}

#[cfg(target_os = "linux")]
fn protected_push_signer(
    repository: &Repository,
) -> Result<Option<(
    UnixProtectedCommitSigningProvider,
    mrml_git::HybridTrustPolicy,
    mrml_openpgp::PublicKeyV6,
    [u8; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES],
)>> {
    let provider = repository
        .config_value("gpg.protected", "signerProvider")
        .map_err(|error| anyhow!("{}", error))?;
    let Some(provider) = provider else { return Ok(None) };
    if provider != "unix-v1" {
        return Err(anyhow!("protected signer provider is unavailable"));
    }
    let required = |name: &str| {
        repository
            .config_value("gpg.protected", name)
            .map_err(|error| anyhow!("{}", error))?
            .ok_or_else(|| anyhow!("protected signer configuration is incomplete"))
    };
    let socket = required("signerSocket")?;
    let capability_path = required("signerCapabilityFile")?;
    let signer_uid: u32 = required("signerUid")?
        .parse()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| anyhow!("protected signer UID is invalid"))?;
    let signer_gid: u32 = required("signerGid")?
        .parse()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| anyhow!("protected signer GID is invalid"))?;
    let mut capability_bytes = load_protected_secret(&capability_path, 32)?;
    let mut capability = [0; 32];
    capability.copy_from_slice(&capability_bytes);
    erase_secret(&mut capability_bytes);
    let transport = UnixProtectedCommitSigningProvider::new(
        &socket,
        ProtectedSignerPeer { uid: signer_uid, gid: signer_gid },
        ProtectedSignerCapability::new(capability)
            .map_err(|_| anyhow!("protected signer capability is invalid"))?,
    )
    .map_err(|_| anyhow!("protected signer transport configuration is invalid"))?;
    erase_secret(&mut capability);

    let policy_dir = required("trustPolicyDirectory")?;
    let state = LinuxDurableTrustPolicyStore::open(&policy_dir)
        .and_then(|store| store.load())
        .map_err(|_| anyhow!("protected trust policy is unavailable"))?;
    let openpgp_path = required("openpgpPublicKeyFile")?;
    let openpgp_bytes = read_file_bounded(&openpgp_path, mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES)
        .map_err(|_| anyhow!("protected OpenPGP public key is unavailable"))?;
    let mut openpgp_scratch = [0; mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let openpgp = mrml_openpgp::parse_public_key_v6_ascii(&openpgp_bytes, &mut openpgp_scratch)
        .map_err(|_| anyhow!("protected OpenPGP public key is invalid"))?;
    let ml_dsa_path = required("mlDsaPublicKeyFile")?;
    let ml_dsa_bytes = read_file_bounded(&ml_dsa_path, mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES)
        .map_err(|_| anyhow!("protected ML-DSA public key is unavailable"))?;
    let ml_dsa: [u8; mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES] = (&*ml_dsa_bytes)
        .try_into()
        .map_err(|_| anyhow!("protected ML-DSA public key is invalid"))?;
    let pair = AuthorizedHybridPair::bind(&openpgp, &ml_dsa);
    let now = mrml_runtime::unix_time_seconds()
        .ok_or_else(|| anyhow!("trusted signing time is unavailable"))?;
    let policy = state
        .active_verification_policy_at(pair, now, true)
        .map_err(|_| anyhow!("protected signing pair is not currently authorized"))?;
    Ok(Some((transport, policy, openpgp, ml_dsa)))
}

#[cfg(target_os = "linux")]
fn load_protected_secret(path: &str, exact: usize) -> Result<Vector<u8>> {
    let mut file = File::open_regular(path)
        .map_err(|_| anyhow!("cannot open protected signer capability"))?;
    if !file.is_owner_only_secret()
        || file.len().map_err(|_| anyhow!("cannot inspect protected signer capability"))?
            != exact as u64
    {
        return Err(anyhow!("protected signer capability file is insecure"));
    }
    let mut bytes = Vector::with_capacity(exact).map_err(|_| anyhow!("allocation failed"))?;
    bytes.resize(exact, 0);
    if file.read_exact(&mut bytes).is_err() {
        erase_secret(&mut bytes);
        return Err(anyhow!("cannot read protected signer capability"));
    }
    Ok(bytes)
}

fn fetch_configured_https(
    repository: &Repository,
    remote_name: &str,
    remote: &HttpsRemote,
) -> Result<mrml_git::FetchResult> {
    match repository_https_provider(repository)?.as_deref() {
        None => fetch_https(repository, remote_name, remote, MAX_HTTPS_PACK_BYTES)
            .map_err(|error| anyhow!("{}", error)),
        Some("standard-input") => {
            let mut provider = StandardInputBearerProvider::read()?;
            fetch_https_authenticated(
                repository,
                remote_name,
                remote,
                MAX_HTTPS_PACK_BYTES,
                &mut provider,
            )
            .map_err(|error| anyhow!("{}", error))
        }
        #[cfg(target_os = "linux")]
        Some("unix-v1") => {
            let mut provider = credential_agent(repository)?;
            fetch_https_authenticated(
                repository,
                remote_name,
                remote,
                MAX_HTTPS_PACK_BYTES,
                &mut provider,
            )
            .map_err(|error| anyhow!("{}", error))
        }
        Some(_) => Err(anyhow!("HTTPS credential provider is unavailable")),
    }
}

fn print_ssh_remote(name: &str, url: &str, remote: &SshRemote) {
    println!("{} {}", "remote".green().bold(), name);
    println!("{} {}", "url".green().bold(), url);
    println!("{} {}", "destination".green().bold(), remote.destination());
    println!("{} {}", "path".green().bold(), remote.path);
    println!(
        "{} {}",
        "port".green().bold(),
        remote
            .port
            .map(|value| format!("{}", value))
            .unwrap_or_else(|| "default".into())
    );
}

fn ssh_credentials_paths(
    private_path: &str,
    host_path: &str,
) -> Result<(RsaPrivateKey, Vector<u8>)> {
    let private = load_development_rsa_key(private_path)?;
    let host = read_file_text_bounded(host_path, 64 * 1024)
        .map_err(|_| anyhow!("cannot read pinned SSH host key"))?;
    let host = parse_rsa_public_line(&host)
        .and_then(|key| encode_rsa_public_key(&key))
        .map_err(|error| anyhow!("invalid SSH host key: {}", error))?;
    Ok((private, host))
}

fn development_key_files_enabled() -> bool {
    mrml_runtime::environment_variable("MRML_GIT_DEVELOPMENT_KEY_FILES").as_deref() == Some("1")
}

#[inline(never)]
fn erase_secret(bytes: &mut [u8]) {
    mrml_crypto::erase_secret_bytes(bytes);
}

fn load_development_secret(path: &str, maximum: usize) -> Result<Vector<u8>> {
    if !development_key_files_enabled() {
        return Err(anyhow!(
            "key-file providers are disabled; use a signer or credential provider"
        ));
    }
    let mut file =
        File::open_regular(path).map_err(|_| anyhow!("cannot open development SSH private key"))?;
    if !file.is_owner_only_secret() {
        return Err(anyhow!(
            "development key must be owned by this user with mode 0400 or 0600"
        ));
    }
    let length = usize::try_from(
        file.len()
            .map_err(|_| anyhow!("cannot inspect development key"))?,
    )
    .ok()
    .filter(|length| *length != 0 && *length <= maximum)
    .ok_or_else(|| anyhow!("development SSH private key has an invalid size"))?;
    let mut bytes =
        Vector::with_capacity(length).map_err(|_| anyhow!("cannot allocate key buffer"))?;
    bytes.resize(length, 0);
    if file.read_exact(&mut bytes).is_err() {
        erase_secret(&mut bytes);
        return Err(anyhow!("cannot read development SSH private key"));
    }
    Ok(bytes)
}

fn load_development_rsa_key(path: &str) -> Result<RsaPrivateKey> {
    require_experimental_ssh()?;
    let mut bytes = load_development_secret(path, 64 * 1024)?;
    let parsed = core::str::from_utf8(&bytes)
        .map_err(|_| anyhow!("development SSH private key is not text"))
        .and_then(|text| {
            parse_rsa_private_pem(text)
                .map_err(|error| anyhow!("invalid development SSH private key: {}", error))
        });
    erase_secret(&mut bytes);
    parsed
}

fn ssh_credentials(repository: &Repository) -> Result<(RsaPrivateKey, Vector<u8>)> {
    let provider = repository
        .config_value("ssh", "credentialProvider")
        .map_err(|error| anyhow!("{}", error))?;
    if provider.as_deref() != Some("development-key-file") {
        return Err(anyhow!("SSH credential provider is unavailable"));
    }
    let private = repository
        .config_value("ssh", "developmentPrivateKeyFile")
        .map_err(|error| anyhow!("{}", error))?
        .ok_or_else(|| anyhow!("development SSH credential is incomplete"))?;
    let host = repository
        .config_value("ssh", "hostKey")
        .map_err(|error| anyhow!("{}", error))?
        .ok_or_else(|| anyhow!("run ssh auth <private-key.pem> <host-public-key> first"))?;
    ssh_credentials_paths(&private, &host)
}
fn repository_ssh_signing_key(repository: &Repository) -> Result<RsaPrivateKey> {
    let provider = repository
        .config_value("gpg.ssh", "signerProvider")
        .map_err(|error| anyhow!("{}", error))?;
    if provider.as_deref() != Some("development-key-file") {
        return Err(anyhow!("SSH signer provider is unavailable"));
    }
    let path = repository
        .config_value("gpg.ssh", "developmentPrivateKeyFile")
        .map_err(|error| anyhow!("{}", error))?
        .ok_or_else(|| anyhow!("development SSH signer is incomplete"))?;
    load_development_rsa_key(&path)
}
fn repository_ssh_allowed_signer_text(repository: &LocalCommitVerification<'_>) -> Result<Text> {
    require_experimental_ssh()?;
    let path = repository
        .config_value("gpg.ssh", "allowedSignersFile")
        .map_err(|error| anyhow!("{}", error))?
        .ok_or_else(|| anyhow!("signing verification requires an allowed signer file"))?;
    let path = join_path(repository.worktree(), &path);
    read_file_text_bounded(&path, 64 * 1024).map_err(|_| anyhow!("cannot read allowed signer"))
}

fn repository_ssh_verification_key(repository: &LocalCommitVerification<'_>) -> Result<mrml_ssh::AllowedSigningKey> {
    let text = repository_ssh_allowed_signer_text(repository)?;
    mrml_ssh::AllowedSigningKey::parse(&text).map_err(|error| anyhow!("invalid allowed signer: {}", error))
}

// The ordinary commit query can opt into this key profile without extending
// the shared signer parser used by signing, tags, and protected operations.
fn configured_p521_commit_key(text: &str) -> Result<mrml_ssh::P521GitPublicKey> {
    let line = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    if line.contains(['\r', '\n']) {
        return Err(anyhow!("expected one unconditional P-521 signer line"));
    }
    let (principal, public_key) = line
        .split_once(' ')
        .ok_or_else(|| anyhow!("expected a literal principal and P-521 public key"))?;
    if principal.is_empty()
        || !principal.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"@._+-".contains(&byte))
    {
        return Err(anyhow!("invalid P-521 signer principal"));
    }
    mrml_ssh::P521GitPublicKey::parse(public_key)
        .map_err(|error| anyhow!("invalid P-521 allowed signer: {}", error))
}

fn repository_signature_format(repository: &LocalCommitVerification<'_>) -> Result<GitSignatureFormat> {
    let configured = repository
        .config_value("gpg", "format")
        .map_err(|error| anyhow!("{}", error))?;
    match configured.as_deref() {
        None => {
            let user_key = repository
                .config_value("user", "signingkey")
                .map_err(|error| anyhow!("{}", error))?;
            let ssh_provider = repository
                .config_value("gpg.ssh", "signerProvider")
                .map_err(|error| anyhow!("{}", error))?;
            let ssh_allowed = repository
                .config_value("gpg.ssh", "allowedSignersFile")
                .map_err(|error| anyhow!("{}", error))?;
            if user_key.is_none() && (ssh_provider.is_some() || ssh_allowed.is_some()) {
                Ok(GitSignatureFormat::Ssh)
            } else {
                Ok(GitSignatureFormat::OpenPgp)
            }
        }
        Some(value)
            if value.eq_ignore_ascii_case("openpgp") || value.eq_ignore_ascii_case("gpg") =>
        {
            Ok(GitSignatureFormat::OpenPgp)
        }
        Some(value) if value.eq_ignore_ascii_case("ssh") => Ok(GitSignatureFormat::Ssh),
        Some(value) => Err(anyhow!("unsupported Git signature format '{}'", value)),
    }
}

fn repository_openpgp_public_key(repository: &LocalCommitVerification<'_>) -> Result<Text> {
    let configured = repository
        .config_value("gpg.openpgp", "publicKeyFile")
        .map_err(|error| anyhow!("{}", error))?;
    let path = configured.unwrap_or_else(|| MRML_OPENPGP_PUBLIC_KEY.into());
    let path = if mrml_runtime::path_is_absolute(&path) {
        path
    } else {
        join_path(repository.worktree(), &path)
    };
    if !path_is_file(&path) {
        return Err(anyhow!(
            "OpenPGP verification key '{}' is unavailable; configure gpg.openpgp.publicKeyFile",
            path
        ));
    }
    Ok(path)
}

fn repository_openpgp_seed(repository: &Repository) -> Result<Text> {
    let provider = repository
        .config_value("gpg.openpgp", "signerProvider")
        .map_err(|error| anyhow!("{}", error))?;
    if provider.as_deref() != Some("development-key-file") {
        return Err(anyhow!("OpenPGP signer provider is unavailable"));
    }
    let configured = repository
        .config_value("gpg.openpgp", "privateSeedFile")
        .map_err(|error| anyhow!("{}", error))?
        .ok_or_else(|| {
            anyhow!(
                "OpenPGP signing requires gpg.openpgp.privateSeedFile; run signing configure-openpgp"
            )
        })?;
    let path = if mrml_runtime::path_is_absolute(&configured) {
        configured
    } else {
        join_path(&repository.worktree, &configured)
    };
    if !path_is_file(&path) {
        return Err(anyhow!("configured OpenPGP private seed is unavailable"));
    }
    Ok(path)
}

fn repository_openpgp_fingerprint_text(repository: &LocalCommitVerification<'_>) -> Result<Text> {
    repository
        .config_value("gpg.openpgp", "allowedFingerprint")
        .map_err(|error| anyhow!("{}", error))
        .map(|value| value.unwrap_or_else(|| MRML_OPENPGP_FINGERPRINT.into()))
}

fn repository_openpgp_fingerprint(repository: &LocalCommitVerification<'_>) -> Result<OpenPgpFingerprint> {
    let value = repository_openpgp_fingerprint_text(repository)?;
    OpenPgpFingerprint::parse_hex(&value)
        .map_err(|error| anyhow!("invalid primary fingerprint: {}", error))
}

fn openpgp_fingerprint_text(fingerprint: OpenPgpFingerprint) -> Text {
    let mut encoded = [0u8; 40];
    fingerprint
        .write_hex(&mut encoded)
        .expect("fixed OpenPGP fingerprint buffer");
    core::str::from_utf8(&encoded)
        .expect("hexadecimal OpenPGP fingerprint")
        .into()
}

fn repository_openpgp_revoked(repository: &LocalCommitVerification<'_>) -> Result<bool> {
    let configured = repository
        .config_value("gpg.openpgp", "revoked")
        .map_err(|error| anyhow!("{}", error))?;
    match configured.as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(anyhow!("invalid gpg.openpgp.revoked value")),
    }
}

fn repository_openpgp_key_not_after(
    repository: &LocalCommitVerification<'_>,
    fingerprint: OpenPgpFingerprint,
) -> Result<Option<u64>> {
    let configured = repository
        .config_value("gpg.openpgp", "keyNotAfter")
        .map_err(|error| anyhow!("{}", error))?;
    match configured.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("none") => Ok(None),
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|value| *value != 0)
            .map(Some)
            .ok_or_else(|| anyhow!("invalid gpg.openpgp.keyNotAfter value")),
        None if fingerprint
            == OpenPgpFingerprint::parse_hex(MRML_OPENPGP_FINGERPRINT)
                .expect("checked MRML fingerprint") =>
        {
            Ok(Some(MRML_OPENPGP_KEY_NOT_AFTER))
        }
        None => Ok(None),
    }
}

fn repository_openpgp_digest(repository: &Repository) -> Result<OpenPgpDigestAlgorithm> {
    let configured = repository
        .config_value("gpg.openpgp", "digestAlgorithm")
        .map_err(|error| anyhow!("{}", error))?;
    match configured.as_deref() {
        None => Ok(OpenPgpDigestAlgorithm::Sha512),
        Some(value) if value.eq_ignore_ascii_case("sha256") => Ok(OpenPgpDigestAlgorithm::Sha256),
        Some(value) if value.eq_ignore_ascii_case("sha384") => Ok(OpenPgpDigestAlgorithm::Sha384),
        Some(value) if value.eq_ignore_ascii_case("sha512") => Ok(OpenPgpDigestAlgorithm::Sha512),
        Some(value) => Err(anyhow!(
            "unsupported OpenPGP digest '{}'; use sha256, sha384, or sha512",
            value
        )),
    }
}

const fn openpgp_digest_name(digest: OpenPgpDigestAlgorithm) -> &'static str {
    match digest {
        OpenPgpDigestAlgorithm::Sha256 => "sha256",
        OpenPgpDigestAlgorithm::Sha384 => "sha384",
        OpenPgpDigestAlgorithm::Sha512 => "sha512",
    }
}

const fn signing_interface_digest(
    digest: OpenPgpDigestAlgorithm,
) -> InterfaceOpenPgpDigestAlgorithm {
    match digest {
        OpenPgpDigestAlgorithm::Sha256 => InterfaceOpenPgpDigestAlgorithm::Sha256,
        OpenPgpDigestAlgorithm::Sha384 => InterfaceOpenPgpDigestAlgorithm::Sha384,
        OpenPgpDigestAlgorithm::Sha512 => InterfaceOpenPgpDigestAlgorithm::Sha512,
    }
}

fn load_openpgp_public_key(repository: &LocalCommitVerification<'_>) -> Result<OpenPgpPublicKey> {
    let path = repository_openpgp_public_key(repository)?;
    let public = read_file_bounded(&path, mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES)
        .map_err(|_| anyhow!("cannot read OpenPGP public key"))?;
    let mut scratch = [0u8; mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let key = parse_public_key_ascii(&public, &mut scratch)
        .map_err(|error| anyhow!("invalid OpenPGP public key: {}", error))?;
    if key.fingerprint() != repository_openpgp_fingerprint(repository)? {
        return Err(anyhow!(
            "OpenPGP public key fingerprint does not match owner policy"
        ));
    }
    Ok(key)
}

fn load_openpgp_signing_key(repository: &Repository) -> Result<OpenPgpSigningKey> {
    let public = load_openpgp_public_key(&repository.commit_verification())?;
    let path = repository_openpgp_seed(repository)?;
    let mut bytes = load_development_secret(&path, 32)?;
    if bytes.len() != 32 {
        erase_secret(&mut bytes);
        return Err(anyhow!("development OpenPGP seed must be exactly 32 bytes"));
    }
    let result = OpenPgpSigningKey::from_seed_bytes_and_public_key(&mut bytes, public)
        .map_err(|error| anyhow!("invalid OpenPGP private seed: {}", error));
    erase_secret(&mut bytes);
    result
}

fn sign_openpgp(
    repository: &Repository,
    payload: &[u8],
    purpose: OpenPgpGitSigningPurpose,
) -> Result<Text> {
    let digest_algorithm = repository_openpgp_digest(repository)?;
    let interface_digest = signing_interface_digest(digest_algorithm);
    if InterfaceOpenPgpDigestAlgorithm::from_wire(interface_digest.wire()).is_none() {
        return Err(anyhow!(
            "OpenPGP digest is unavailable through the signing interface"
        ));
    }
    let key = load_openpgp_signing_key(repository)?;
    let fingerprint = repository_openpgp_fingerprint(&repository.commit_verification())?;
    let not_after = repository_openpgp_key_not_after(&repository.commit_verification(), fingerprint)?;
    let revoked = repository_openpgp_revoked(&repository.commit_verification())?;
    let public_key = key.public_key();
    let armor = sign_git_payload_via_interface(
        key,
        purpose,
        interface_digest,
        not_after,
        revoked,
        payload,
        mrml_runtime::unix_time_seconds,
    )
    .map_err(|error| anyhow!("OpenPGP signing failed: {}", error))?;
    let validation_time = mrml_runtime::unix_time_seconds()
        .ok_or_else(|| anyhow!("system time is unavailable for OpenPGP policy"))?;
    let mut scratch = [0u8; mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES];
    verify_detached_ascii(
        &public_key,
        payload,
        &armor,
        &OpenPgpVerificationPolicy {
            expected_primary_fingerprint: fingerprint,
            validation_time: Some(validation_time),
            key_not_after: not_after,
            key_revoked: revoked,
            enforce_signature_expiration: true,
        },
        &mut scratch,
    )
    .map_err(|error| anyhow!("OpenPGP signing self-check failed: {}", error))?;
    let armor = core::str::from_utf8(&armor)
        .map_err(|_| anyhow!("OpenPGP library returned non-UTF-8 ASCII armor"))?;
    Ok(armor.into())
}

fn verify_openpgp(repository: &LocalCommitVerification<'_>, payload: &[u8], armor: &str) -> Result<()> {
    let public_key = load_openpgp_public_key(repository)?;
    let fingerprint = repository_openpgp_fingerprint(repository)?;
    let not_after = repository_openpgp_key_not_after(repository, fingerprint)?;
    let revoked = repository_openpgp_revoked(repository)?;
    let now = mrml_runtime::unix_time_seconds()
        .ok_or_else(|| anyhow!("system time is unavailable for OpenPGP policy"))?;
    let mut scratch = [0u8; mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES];
    verify_detached_ascii(
        &public_key,
        payload,
        armor.as_bytes(),
        &OpenPgpVerificationPolicy {
            expected_primary_fingerprint: fingerprint,
            validation_time: Some(now),
            key_not_after: not_after,
            key_revoked: revoked,
            enforce_signature_expiration: true,
        },
        &mut scratch,
    )
    .map_err(|error| anyhow!("OpenPGP verification failed: {}", error))?;
    Ok(())
}

fn repository_identity(repository: &Repository) -> Result<(Text, Text)> {
    let name = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_NAME")
        .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_NAME"))
        .or_else(|| repository.config_value("user", "name").ok().flatten())
        .unwrap_or_else(|| "MRML User".into());
    let email = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_EMAIL")
        .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_EMAIL"))
        .or_else(|| repository.config_value("user", "email").ok().flatten())
        .unwrap_or_else(|| "mrml@localhost".into());
    Ok((name, email))
}

fn repository_signed_commit(
    repository: &Repository,
    message: &str,
    name: &str,
    email: &str,
    timestamp: u64,
) -> Result<mrml_git::ObjectId> {
    match repository_signature_format(&repository.commit_verification())? {
        GitSignatureFormat::Ssh => {
            let key = repository_ssh_signing_key(repository)?;
            repository
                .commit_signed(message, name, email, timestamp, &key)
                .map_err(|error| anyhow!("{}", error))
        }
        GitSignatureFormat::OpenPgp => {
            let mut signing_error = None;
            let result = repository.commit_signed_with(
                message,
                name,
                email,
                timestamp,
                GitSignatureFormat::OpenPgp,
                |payload| match sign_openpgp(
                    repository,
                    payload,
                    OpenPgpGitSigningPurpose::GitCommit,
                ) {
                    Ok(signature) => Ok(signature),
                    Err(error) => {
                        signing_error = Some(format!("{}", error));
                        Err(mrml_git::RepositoryError::Signing)
                    }
                },
                |payload, armor| {
                    verify_openpgp(&repository.commit_verification(), payload, armor)
                        .map_err(|_| mrml_git::RepositoryError::Signing)
                },
            );
            repository_result_with_detail(result, signing_error)
        }
    }
}

fn repository_signed_tag(
    repository: &Repository,
    tag: &str,
    message: &str,
    name: &str,
    email: &str,
    timestamp: u64,
) -> Result<mrml_git::ObjectId> {
    match repository_signature_format(&repository.commit_verification())? {
        GitSignatureFormat::Ssh => {
            let key = repository_ssh_signing_key(repository)?;
            repository
                .create_signed_tag(tag, message, name, email, timestamp, &key)
                .map_err(|error| anyhow!("{}", error))
        }
        GitSignatureFormat::OpenPgp => {
            let mut signing_error = None;
            let result = repository.create_signed_tag_with(
                tag,
                message,
                name,
                email,
                timestamp,
                GitSignatureFormat::OpenPgp,
                |payload| match sign_openpgp(
                    repository,
                    payload,
                    OpenPgpGitSigningPurpose::GitAnnotatedTag,
                ) {
                    Ok(signature) => Ok(signature),
                    Err(error) => {
                        signing_error = Some(format!("{}", error));
                        Err(mrml_git::RepositoryError::Signing)
                    }
                },
                |payload, armor| {
                    verify_openpgp(&repository.commit_verification(), payload, armor)
                        .map_err(|_| mrml_git::RepositoryError::Signing)
                },
            );
            repository_result_with_detail(result, signing_error)
        }
    }
}

fn guide_commit_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

// Public key from docs/keys/mrml-ssh-p521.pub (Git blob 88761654a34b6570579c0ac3ea504fd751e5701e).
// Selected only by the explicit guide option. Repository config cannot select this pin.
const MRML_GUIDE_P521_KEY: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAGNtvrZseEoVQFmnfzlH9wnsrz3pzPrf8TMmmSEHc4jVK3eE3eCBSMZZq81ecjB2gAojbNkQDZZAov0/eQMT8Ok7wC+L7g0c2xcJDyM+vdowcEBMKyuvxXw6ajk7ZGxok5sQfA3wuUqz4CPcl9AipVzKUfHS7Uoiawfq/SqzvUkzrML7w==";

fn verify_guide_commit(repository: &str, revision: &str) -> Result<()> {
    if !guide_commit_id(revision) {
        return Err(anyhow!("--mrml-guide-p521 requires one full commit ID"));
    }
    let key = mrml_ssh::P521GitPublicKey::parse(MRML_GUIDE_P521_KEY)
        .map_err(|error| anyhow!("invalid MRML guide public key: {}", error))?;
    let id = Repository::verify_exact_commit_at(
        repository,
        revision,
        GitSignatureFormat::Ssh,
        |payload, armor| {
            key.verify_git(payload, armor)
                .map_err(|_| mrml_git::RepositoryError::Signing)
        },
    )
    .map_err(|error| anyhow!("MRML guide P-521 commit verification failed: {}", error))?;
    println!("valid MRML guide SSH P-521 signature for commit {}", id);
    Ok(())
}

fn repository_verify_commit(
    repository: &LocalCommitVerification<'_>, id: mrml_git::ObjectId, allow_p521: bool,
) -> Result<Text> {
    match repository_signature_format(repository)? {
        GitSignatureFormat::Ssh => {
            let text = repository_ssh_allowed_signer_text(repository)?;
            let legacy_key = mrml_ssh::AllowedSigningKey::parse(&text);
            if allow_p521 && legacy_key.is_err()
                && text.split_ascii_whitespace().any(|field| field == "ecdsa-sha2-nistp521")
            {
                let key = configured_p521_commit_key(&text)?;
                repository
                    .verify_commit_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
                        key.verify_git(payload, armor).map_err(|_| mrml_git::RepositoryError::Signing)
                    })
                    .map_err(|error| anyhow!("{}", error))?;
                return Ok("SSH".into());
            }
            let key = legacy_key.map_err(|error| anyhow!("invalid allowed signer: {}", error))?;
            repository
                .verify_commit_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
                    key.verify_git(payload, armor).map_err(|_| mrml_git::RepositoryError::Signing)
                })
                .map_err(|error| anyhow!("{}", error))?;
            Ok("SSH".into())
        }
        GitSignatureFormat::OpenPgp => {
            let mut verification_error = None;
            let result = repository.verify_commit_signature_with(
                id,
                GitSignatureFormat::OpenPgp,
                |payload, armor| match verify_openpgp(repository, payload, armor) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        verification_error = Some(format!("{}", error));
                        Err(mrml_git::RepositoryError::Signing)
                    }
                },
            );
            repository_result_with_detail(result, verification_error)?;
            Ok("OpenPGP".into())
        }
    }
}

fn repository_verify_tag(repository: &Repository, id: mrml_git::ObjectId) -> Result<Text> {
    match repository_signature_format(&repository.commit_verification())? {
        GitSignatureFormat::Ssh => {
            let key = repository_ssh_verification_key(&repository.commit_verification())?;
            repository
                .verify_tag_signature_with(id, GitSignatureFormat::Ssh, |payload, armor| {
                    key.verify_git(payload, armor).map_err(|_| mrml_git::RepositoryError::Signing)
                })
                .map_err(|error| anyhow!("{}", error))?;
            Ok("SSH".into())
        }
        GitSignatureFormat::OpenPgp => {
            let mut verification_error = None;
            let result = repository.verify_tag_signature_with(
                id,
                GitSignatureFormat::OpenPgp,
                |payload, armor| match verify_openpgp(&repository.commit_verification(), payload, armor) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        verification_error = Some(format!("{}", error));
                        Err(mrml_git::RepositoryError::Signing)
                    }
                },
            );
            repository_result_with_detail(result, verification_error)?;
            Ok("OpenPGP".into())
        }
    }
}

fn repository_result_with_detail<T>(
    result: core::result::Result<T, mrml_git::RepositoryError>,
    detail: Option<Text>,
) -> Result<T> {
    match (result, detail) {
        (Ok(value), _) => Ok(value),
        (Err(_), Some(detail)) => Err(anyhow!("{}", detail)),
        (Err(error), None) => Err(anyhow!("{}", error)),
    }
}

fn native_fetch(repository: Option<&str>, name: &str) -> Result<()> {
    let repo = native_repository(repository)?;
    let url = remote_url(&repo, name)?;
    let result = if url.starts_with("https://") {
        let remote = HttpsRemote::parse(&url, repository_https_transport(&repo)?)
            .map_err(|error| anyhow!("invalid HTTPS remote: {}", error))?;
        fetch_configured_https(&repo, name, &remote)?
    } else {
        require_experimental_ssh()?;
        let remote =
            SshRemote::parse(&url).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
        let (key, host) = ssh_credentials(&repo)?;
        fetch_ssh(&repo, name, &remote, &key, &host).map_err(|error| anyhow!("{}", error))?
    };
    println!(
        "Fetched {} object(s) and {} branch ref(s) from {}",
        result.objects.len(),
        result.branches.len(),
        name
    );
    Ok(())
}

fn finish_clone(
    repo: &Repository,
    url: &str,
    target: &str,
    result: &mrml_git::FetchResult,
) -> Result<()> {
    let branch = result
        .default_branch
        .as_ref()
        .and_then(|name| result.branches.iter().find(|(branch, _)| branch == name))
        .or_else(|| result.branches.iter().find(|(branch, _)| branch == "main"))
        .or_else(|| {
            result
                .branches
                .iter()
                .find(|(branch, _)| branch == "master")
        })
        .or_else(|| result.branches.first());
    if let Some(branch) = branch {
        repo.checkout_branch_at(&branch.0, branch.1)
            .map_err(|error| anyhow!("{}", error))?;
        repo.set_upstream(&mrml_runtime::mrml_format!("origin/{}", branch.0))
            .map_err(|error| anyhow!("{}", error))?;
        println!("Cloned {} into {} on branch {}", url, target, branch.0);
    } else {
        println!("Cloned empty repository {} into {}", url, target);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const CLONE_AGENT_CONFIG: [(&str, &str); 5] = [
    ("credentialSocket", "MRML_GIT_CREDENTIAL_SOCKET"),
    (
        "credentialCapabilityFile",
        "MRML_GIT_CREDENTIAL_CAPABILITY_FILE",
    ),
    ("credentialUid", "MRML_GIT_CREDENTIAL_UID"),
    ("credentialGid", "MRML_GIT_CREDENTIAL_GID"),
    ("credentialGeneration", "MRML_GIT_CREDENTIAL_GENERATION"),
];

fn clone_https(
    url: &str,
    target: &str,
    remote: &HttpsRemote,
    provider_name: Option<&str>,
    mut provider: Option<&mut dyn HttpsCredentialProvider>,
) -> Result<()> {
    let discovery = match provider.as_deref_mut() {
        Some(auth) => remote.discover_upload_pack_authenticated(auth),
        None => remote.discover_upload_pack(),
    }
    .map_err(|error| anyhow!("{}", error))?;
    let repo = Repository::init_with_format(target, discovery.object_format)
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_remote("origin", url, false)
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_config_value(
        "http",
        "transport",
        match remote.transport {
            HttpsTransport::Http2 => "h2",
            HttpsTransport::Http3V2 => "h3-v2",
        },
    )
    .map_err(|error| anyhow!("{}", error))?;
    #[cfg(target_os = "linux")]
    if provider_name == Some("unix-v1") {
        for (key, environment) in CLONE_AGENT_CONFIG {
            let value = mrml_runtime::environment_variable(environment)
                .ok_or_else(|| anyhow!("HTTPS credential agent configuration is incomplete"))?;
            repo.set_config_value("http", key, &value)
                .map_err(|error| anyhow!("{}", error))?;
        }
    }
    if let Some(name) = provider_name {
        repo.set_config_value("http", "credentialProvider", name)
            .map_err(|error| anyhow!("{}", error))?;
    }
    let result = match provider {
        Some(auth) => {
            fetch_https_authenticated(&repo, "origin", remote, MAX_HTTPS_PACK_BYTES, auth)
        }
        None => fetch_https(&repo, "origin", remote, MAX_HTTPS_PACK_BYTES),
    }
    .map_err(|error| anyhow!("{}", error))?;
    finish_clone(&repo, url, target, &result)
}

fn native_clone(url: &str, explicit_target: Option<&str>) -> Result<()> {
    if url.starts_with("https://") {
        let transport_setting = mrml_runtime::environment_variable("MRML_GIT_HTTPS_TRANSPORT");
        let transport = parse_https_transport(transport_setting.as_deref())?;
        let remote = HttpsRemote::parse(url, transport)
            .map_err(|error| anyhow!("invalid HTTPS remote: {}", error))?;
        let target: Text = explicit_target.map(Into::into).unwrap_or_else(|| {
            remote
                .repository_path
                .rsplit('/')
                .next()
                .unwrap_or("repository.git")
                .trim_end_matches(".git")
                .into()
        });
        let setting = mrml_runtime::environment_variable("MRML_GIT_CREDENTIAL_PROVIDER");
        return match setting.as_deref() {
            None => clone_https(url, &target, &remote, None, None),
            Some("standard-input") => {
                let mut credential = StandardInputBearerProvider::read()?;
                clone_https(url, &target, &remote, Some("standard-input"), Some(&mut credential))
            }
            #[cfg(target_os = "linux")]
            Some("unix-v1") => {
                let mut credential = credential_agent_with(|name| {
                    let (_, environment) = CLONE_AGENT_CONFIG.iter().find(|(key, _)| *key == name)
                        .ok_or_else(|| anyhow!("invalid credential agent setting"))?;
                    mrml_runtime::environment_variable(environment)
                        .ok_or_else(|| anyhow!("HTTPS credential agent configuration is incomplete"))
                })?;
                clone_https(url, &target, &remote, Some("unix-v1"), Some(&mut credential))
            }
            _ => Err(anyhow!("HTTPS credential provider is unavailable")),
        };
    }
    require_experimental_ssh()?;
    let remote = SshRemote::parse(url).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
    let target: Text = explicit_target.map(Into::into).unwrap_or_else(|| {
        remote
            .path
            .rsplit('/')
            .next()
            .unwrap_or("repository")
            .trim_end_matches(".git")
            .into()
    });
    let private_path = mrml_runtime::environment_variable("MRML_GIT_SSH_KEY")
        .ok_or_else(|| anyhow!("clone requires MRML_GIT_SSH_KEY"))?;
    let host_path = mrml_runtime::environment_variable("MRML_GIT_SSH_HOST_KEY")
        .ok_or_else(|| anyhow!("clone requires MRML_GIT_SSH_HOST_KEY"))?;
    let (key, host) = ssh_credentials_paths(&private_path, &host_path)?;
    let remote_info = inspect_ssh(&remote, &key, &host).map_err(|error| anyhow!("{}", error))?;
    let repo = Repository::init_with_format(&target, remote_info.object_format)
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_remote("origin", url, false)
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_config_value("ssh", "credentialProvider", "development-key-file")
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_config_value("ssh", "developmentPrivateKeyFile", &private_path)
        .map_err(|error| anyhow!("{}", error))?;
    repo.set_config_value("ssh", "hostKey", &host_path)
        .map_err(|error| anyhow!("{}", error))?;
    let result =
        fetch_ssh(&repo, "origin", &remote, &key, &host).map_err(|error| anyhow!("{}", error))?;
    finish_clone(&repo, url, &target, &result)
}

fn native_push(repository: Option<&str>, name: &str, branch: Option<&str>) -> Result<()> {
    let repo = native_repository(repository)?;
    let branch = branch
        .map(Into::into)
        .or_else(|| repo.current_branch().ok().flatten())
        .ok_or_else(|| anyhow!("push requires a branch for detached HEAD"))?;
    let url = remote_url(&repo, name)?;
    let result = if url.starts_with("https://") {
        let remote = HttpsRemote::parse(&url, repository_https_transport(&repo)?)
            .map_err(|error| anyhow!("invalid HTTPS remote: {}", error))?;
        match repository_https_provider(&repo)?.as_deref() {
            Some("standard-input") => {
                let mut provider = StandardInputBearerProvider::read()?;
                #[cfg(target_os = "linux")]
                if let Some((transport, policy, openpgp, ml_dsa)) = protected_push_signer(&repo)? {
                    let mut scratch = [0; mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES];
                    let mut signer = CapabilityVerifiedProofSigner::new(
                        transport, policy, &openpgp, &ml_dsa, &mut scratch,
                    )
                    .map_err(|_| anyhow!("protected signer policy is invalid"))?;
                    push_https_protected_authenticated(
                        &repo,
                        name,
                        &branch,
                        &remote,
                        &mut provider,
                        &mut signer,
                        HistoryVerificationLimits::default(),
                    )
                    .map_err(|error| anyhow!("{}", error))?
                } else {
                    mrml_git::push_https_authenticated(&repo, name, &branch, &remote, &mut provider)
                        .map_err(|error| anyhow!("{}", error))?
                }
                #[cfg(not(target_os = "linux"))]
                mrml_git::push_https_authenticated(&repo, name, &branch, &remote, &mut provider)
                    .map_err(|error| anyhow!("{}", error))?
            }
            #[cfg(target_os = "linux")]
            Some("unix-v1") => {
                let mut provider = credential_agent(&repo)?;
                if let Some((transport, policy, openpgp, ml_dsa)) = protected_push_signer(&repo)? {
                    let mut scratch = [0; mrml_openpgp::MAX_OPENPGP_SIGNATURE_BYTES];
                    let mut signer = CapabilityVerifiedProofSigner::new(
                        transport, policy, &openpgp, &ml_dsa, &mut scratch,
                    )
                    .map_err(|_| anyhow!("protected signer policy is invalid"))?;
                    push_https_protected_authenticated(
                        &repo, name, &branch, &remote, &mut provider, &mut signer,
                        HistoryVerificationLimits::default(),
                    )
                    .map_err(|error| anyhow!("{}", error))?
                } else {
                    mrml_git::push_https_authenticated(&repo, name, &branch, &remote, &mut provider)
                        .map_err(|error| anyhow!("{}", error))?
                }
            }
            _ => {
                return Err(anyhow!(
                    "protected HTTPS push requires http.credentialProvider=standard-input"
                ));
            }
        }
    } else {
        require_experimental_ssh()?;
        let remote =
            SshRemote::parse(&url).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
        let (key, host) = ssh_credentials(&repo)?;
        push_ssh(&repo, name, &branch, &remote, &key, &host)
            .map_err(|error| anyhow!("{}", error))?
    };
    if result.old == result.new {
        println!("Everything up to date.");
    } else {
        println!(
            "Pushed {} to {}/{}",
            &result.new.to_hex()[..12],
            name,
            branch
        );
    }
    Ok(())
}

fn config_value(repository: Option<&str>, key: &str) -> Option<Text> {
    let (section, name) = key.rsplit_once('.')?;
    native_repository(repository)
        .ok()?
        .config_value(section, name)
        .ok()
        .flatten()
}

fn print_signing_status(repository: Option<&str>) -> Result<()> {
    let repo = native_repository(repository)?;
    let signature_format = repository_signature_format(&repo.commit_verification())?;
    println!(
        "{} {}",
        "object format".green().bold(),
        repo.object_format()
    );
    println!(
        "{} {}",
        "signature format".green().bold(),
        match signature_format {
            GitSignatureFormat::OpenPgp => "openpgp",
            GitSignatureFormat::Ssh => "ssh",
        }
    );
    for (label, key) in [
        ("key selector", "user.signingkey"),
        ("commit auto-sign", "commit.gpgsign"),
        ("tag auto-sign", "tag.gpgsign"),
    ] {
        println!(
            "{} {}",
            label.green().bold(),
            config_value(repository, key).unwrap_or_else(|| "not configured".into())
        );
    }
    match signature_format {
        GitSignatureFormat::OpenPgp => {
            match repository_openpgp_public_key(&repo.commit_verification()) {
                Ok(path) => println!("{} {}", "public key".green().bold(), path),
                Err(error) => println!("{} {}", "public key".yellow().bold(), error),
            }
            println!(
                "{} {}",
                "private seed".green().bold(),
                if repository_openpgp_seed(&repo).is_ok() {
                    "configured"
                } else {
                    "not configured"
                }
            );
            println!(
                "{} {}",
                "primary fingerprint".green().bold(),
                repository_openpgp_fingerprint_text(&repo.commit_verification())?
            );
            let digest = repository_openpgp_digest(&repo)?;
            println!(
                "{} {} (interface {})",
                "signature digest".green().bold(),
                openpgp_digest_name(digest),
                signing_interface_digest(digest).wire()
            );
            let fingerprint = repository_openpgp_fingerprint(&repo.commit_verification())?;
            println!(
                "{} {}",
                "key not after".green().bold(),
                repository_openpgp_key_not_after(&repo.commit_verification(), fingerprint)?
                    .map(|value| format!("{}", value))
                    .unwrap_or_else(|| "not configured".into())
            );
            println!(
                "{} {}",
                "owner revocation".green().bold(),
                if repository_openpgp_revoked(&repo.commit_verification())? {
                    "revoked"
                } else {
                    "not revoked"
                }
            );
        }
        GitSignatureFormat::Ssh => println!(
            "{} {}",
            "allowed signers".green().bold(),
            config_value(repository, "gpg.ssh.allowedSignersFile")
                .unwrap_or_else(|| "not configured".into())
        ),
    }
    Ok(())
}

enum InspectionStatus<'a> {
    Branch,
    Literal { path: &'a Text, nul: bool },
    Porcelain {
        untracked: Option<StatusUntracked>,
        nul: bool,
        v2: bool,
        branch: bool,
        exact_renames: bool,
        no_renames: bool,
        no_ahead_behind: bool,
        show_stash: bool,
    },
}

enum StatusUsage<'a> {
    UnsupportedOption(&'a str),
    InvalidUntrackedMode(&'a str),
    UnsupportedLiteralProfile,
    MissingPorcelain,
    BranchRequiresPorcelain,
    ShortRequiresBranchNul,
    ExactRenamesRequireV2Nul,
    NoRenamesRequiresV2Nul,
    NoAheadBehindRequiresBranchV2,
    StashRequiresOrdinaryBranchV2,
}

impl core::fmt::Display for StatusUsage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedOption(option) => write!(f, "unsupported status option '{option}'"),
            Self::InvalidUntrackedMode(mode) => write!(f, "invalid untracked files mode '{mode}'"),
            Self::UnsupportedLiteralProfile =>
                f.write_str("literal status requires --porcelain=v1 --untracked-files=no [-z] -- PATH"),
            Self::MissingPorcelain => f.write_str("status options require --porcelain or -z"),
            Self::BranchRequiresPorcelain => f.write_str("--branch requires an explicit porcelain format or --short -z"),
            Self::ShortRequiresBranchNul => f.write_str("short status options require --short --branch -z without --porcelain"),
            Self::ExactRenamesRequireV2Nul => f.write_str("--find-renames=100% requires --porcelain=v2 -z"),
            Self::NoRenamesRequiresV2Nul => f.write_str("--no-renames requires --porcelain=v2 -z"),
            Self::NoAheadBehindRequiresBranchV2 =>
                f.write_str("--no-ahead-behind requires --porcelain=v2 --branch and does not support standalone --no-renames"),
            Self::StashRequiresOrdinaryBranchV2 =>
                f.write_str("stash options require ordinary --porcelain=v2 --branch"),
        }
    }
}

fn inspection_status(args: &[Text]) -> core::result::Result<Option<InspectionStatus<'_>>, StatusUsage<'_>> {
    if args.is_empty() {
        return Ok(None);
    }
    if matches!(args, [short, branch] if short == "--short" && branch == "--branch") {
        return Ok(Some(InspectionStatus::Branch));
    }
    if let Some(separator) = args.iter().position(|option| option == "--") {
        let [path] = &args[separator + 1..] else {
            return Err(StatusUsage::UnsupportedLiteralProfile);
        };
        let options = &args[..separator];
        let nul = options.iter().any(|arg| arg == "-z");
        if options.len() != 2 + usize::from(nul)
            || !options.iter().any(|arg| arg == "--porcelain=v1" || arg == "--porcelain")
            || !options.iter().any(|arg| arg == "--untracked-files=no" || arg == "-uno")
        {
            return Err(StatusUsage::UnsupportedLiteralProfile);
        }
        return Ok(Some(InspectionStatus::Literal { path, nul }));
    }
    let (mut porcelain, mut nul, mut branch) = (None, false, None);
    let mut short = false;
    let mut exact_renames = false;
    let mut no_renames = false;
    let mut no_ahead_behind = false;
    let mut show_stash = None;
    let mut untracked_mode = None;
    for arg in args {
        let option = arg.as_str();
        match option {
            "--porcelain" | "--porcelain=v1" => porcelain = Some(false),
            "--porcelain=v2" => porcelain = Some(true),
            "--short" | "-s" => short = true,
            "--find-renames=100%" => exact_renames = true,
            "--no-renames" => no_renames = true,
            "--no-ahead-behind" => no_ahead_behind = true,
            "--show-stash" => show_stash = Some(true),
            "--no-show-stash" => show_stash = Some(false),
            "--branch" | "-b" => branch = Some(true),
            "--no-branch" => branch = Some(false),
            "-z" => nul = true,
            "-u" | "--untracked-files" => untracked_mode = Some("all"),
            _ => {
                let mode = option.strip_prefix("--untracked-files=")
                    .or_else(|| option.strip_prefix("-u"))
                    .ok_or(StatusUsage::UnsupportedOption(option))?;
                untracked_mode = Some(mode);
            }
        }
    }
    if short && (porcelain.is_some() || branch != Some(true) || !nul) {
        return Err(StatusUsage::ShortRequiresBranchNul);
    }
    if porcelain.is_none() && !nul {
        return Err(StatusUsage::MissingPorcelain);
    }
    let untracked = untracked_mode.map(|mode| StatusUntracked::parse(mode)
        .ok_or(StatusUsage::InvalidUntrackedMode(mode))).transpose()?;
    let v2 = porcelain.unwrap_or(false);
    if !v2 && branch.is_some() && !(branch == Some(true) && (porcelain.is_some() || short)) {
        return Err(StatusUsage::BranchRequiresPorcelain);
    }
    if exact_renames && (!v2 || (!nul && !no_ahead_behind)) {
        return Err(StatusUsage::ExactRenamesRequireV2Nul);
    }
    if no_renames && (!v2 || (!nul && !(no_ahead_behind && exact_renames))) {
        return Err(StatusUsage::NoRenamesRequiresV2Nul);
    }
    if no_ahead_behind && (!v2 || branch != Some(true) || (no_renames && !exact_renames)) {
        return Err(StatusUsage::NoAheadBehindRequiresBranchV2);
    }
    if show_stash.is_some()
        && (!v2 || branch != Some(true) || exact_renames || no_renames
            || (no_ahead_behind && show_stash == Some(false)))
    {
        return Err(StatusUsage::StashRequiresOrdinaryBranchV2);
    }
    Ok(Some(InspectionStatus::Porcelain {
        untracked, nul, v2, branch: branch.unwrap_or(false), exact_renames, no_renames, no_ahead_behind,
        show_stash: show_stash.unwrap_or(false),
    }))
}

fn fatal_status_usage(error: StatusUsage<'_>) -> mrml_error::Error {
    if let StatusUsage::InvalidUntrackedMode(mode) = error {
        let _ = mrml_runtime::write_stderr(format_args!("fatal: Invalid untracked files mode '{mode}'\n"));
        mrml_runtime::exit_process(128);
    }
    anyhow!("{}", error)
}

fn rev_parse_abbreviated_head(repository: Option<&str>, args: &[Text]) -> Result<()> {
    let Some((operand, options)) = args.split_last() else {
        return Err(anyhow!("--abbrev-ref requires the HEAD operand"));
    };
    let mut abbreviated = false;
    let mut verify = false;
    let mut quiet = false;
    for option in options {
        match option.as_str() {
            "--abbrev-ref" | "--abbrev-ref=strict" | "--abbrev-ref=loose" if !abbreviated => abbreviated = true,
            "--verify" if !verify => verify = true,
            "--quiet" | "-q" if !quiet => quiet = true,
            _ => return Err(anyhow!("unsupported rev-parse --abbrev-ref option")),
        }
    }
    if operand != "HEAD" || !abbreviated {
        return Err(anyhow!("--abbrev-ref requires the HEAD operand"));
    }
    check_worktree_query_environment()?;
    match Repository::abbreviated_head_at(repository.unwrap_or("."))
        .map_err(|error| anyhow!("{}", error))?
    {
        Some(name) => println!("{}", name),
        None if verify => rev_parse_missing(quiet),
        None => {
            // Git echoes the unresolved operand before reporting this error.
            println!("HEAD");
            let _ = mrml_runtime::write_stderr(format_args!(
                "fatal: ambiguous argument 'HEAD': unknown revision or path not in the working tree.\n\
                 Use '--' to separate paths from revisions, like this:\n\
                 'git <command> [<revision>...] -- [<file>...]'\n"
            ));
            mrml_runtime::exit_process(128);
        }
    }
    Ok(())
}

fn check_exact_graph_query_environment() -> Result<()> {
    check_worktree_query_environment()?;
    for key in ["GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS"] {
        if mrml_runtime::environment_variable(key).is_some() {
            return Err(anyhow!("unsupported Git ancestry environment override"));
        }
    }
    Ok(())
}

fn check_worktree_query_environment() -> Result<()> {
    for key in [
        "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
    ] {
        if mrml_runtime::environment_variable(key).is_some() {
            return Err(anyhow!("unsupported Git repository environment override"));
        }
    }
    Ok(())
}

enum ExactTreeOutput {
    Records { nul: bool },
    Names { nul: bool },
    ObjectIds { nul: bool },
    Long { nul: bool },
}

fn text_tree_name(name: &str, quote_high: bool) -> Option<Text> {
    if !name.contains('"') && (!quote_high || name.is_ascii()) {
        return None;
    }
    let mut quoted = Text::from("\"");
    for character in name.chars() {
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            character if quote_high && !character.is_ascii() => {
                let mut bytes = [0; 4];
                for byte in character.encode_utf8(&mut bytes).bytes() {
                    quoted.push_str(&format!("\\{byte:03o}"));
                }
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    Some(quoted)
}

fn plain_tree_name(name: &str) -> bool {
    name.bytes().all(|b| matches!(b, b' '..=b'~') && !matches!(b, b'"' | b'\\'))
}

fn list_exact_tree(
    start: &str, name: &str, mode: ExactTreeOutput, selected: &[Text], directories_only: bool,
) -> Result<()> {
    const MAX_DIRECT_SELECTIONS: usize = 64;
    if selected.len() > MAX_DIRECT_SELECTIONS {
        return Err(anyhow!("ls-tree accepts at most {MAX_DIRECT_SELECTIONS} direct entry names"));
    }
    for entry in selected {
        let entry = entry.as_str();
        if entry.is_empty() || entry.len() > 255 || matches!(entry, "." | "..")
            || entry.eq_ignore_ascii_case(".git")
            || !entry.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
        {
            return Err(anyhow!("ls-tree requires literal direct entry names"));
        }
    }
    if !selected.is_empty() {
        for key in ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"] {
            if mrml_runtime::environment_variable(key).is_some() {
                return Err(anyhow!("unsupported Git pathspec override"));
            }
        }
    }
    let form = match mode {
        ExactTreeOutput::Records { nul: true } => "ls-tree -z",
        ExactTreeOutput::Records { nul: false } => "ls-tree",
        ExactTreeOutput::Names { nul } => if nul { "ls-tree -z" } else { "ls-tree --name-only" },
        ExactTreeOutput::ObjectIds { .. } => "ls-tree --object-only",
        ExactTreeOutput::Long { .. } => "ls-tree --long",
    };
    check_exact_graph_query_environment()?;
    let repo = native_repository(Some(start))?;
    let directory = mrml_runtime::canonical_path(start)
        .map_err(|error| anyhow!("{}", error))?;
    if directory != repo.worktree {
        return Err(anyhow!("{} requires a primary checkout root", form));
    }
    let id = mrml_git::ObjectId::parse_for(repo.object_format(), name)
        .filter(|id| !id.is_zero())
        .ok_or_else(|| anyhow!("{} requires a full tree ID", form))?;
    Repository::verified_exact_object_at(&directory, name)
        .map_err(|error| anyhow!("{}", error))?;
    let object = repo.read_object(id).map_err(|error| anyhow!("{}", error))?;
    if object.kind != mrml_git::ObjectKind::Tree {
        return Err(anyhow!("{} requires a tree object", form));
    }
    if object.contents.len() > 1 << 20 {
        return Err(anyhow!("tree exceeds ls-tree listing bounds"));
    }
    let entries = parse_tree_with_format(&object.contents, repo.object_format())
        .map_err(|error| anyhow!("{}", error))?;
    let mut output = Text::new();
    let mut blob_budget = mrml_git::MAX_DIFF_OUTPUT;
    for entry in &entries {
        let kind = match entry.mode {
            0o40000 => "tree",
            0o100644 | 0o100755 => "blob",
            _ => return Err(anyhow!("unsupported ls-tree entry mode")),
        };
        if entry.name.eq_ignore_ascii_case(".git") || entry.id.is_zero() {
            return Err(anyhow!("unsupported ls-tree entry"));
        }
        if !selected.is_empty() && !selected.contains(&entry.name) {
            continue;
        }
        if directories_only && entry.mode != 0o40000 {
            continue;
        }
        let (prefix, name, terminator) = match mode {
            ExactTreeOutput::Records { nul } => {
                if !nul && !plain_tree_name(entry.name.as_str()) {
                    return Err(anyhow!("ls-tree requires -z for names needing quoting"));
                }
                (
                    format!("{:06o} {kind} {}\t", entry.mode, entry.id),
                    entry.name.as_str(),
                    if nul { '\0' } else { '\n' },
                )
            }
            ExactTreeOutput::Names { nul } => {
                if !nul && !plain_tree_name(entry.name.as_str()) {
                    return Err(anyhow!("ls-tree --name-only requires -z for names needing quoting"));
                }
                (Text::new(), entry.name.as_str(), if nul { '\0' } else { '\n' })
            }
            ExactTreeOutput::ObjectIds { nul } => (
                format!("{}", entry.id), "", if nul { '\0' } else { '\n' },
            ),
            ExactTreeOutput::Long { nul } => {
                if !nul && !plain_tree_name(entry.name.as_str()) {
                    return Err(anyhow!("ls-tree --long requires -z for names needing quoting"));
                }
                let size = if kind == "tree" {
                    format!("{:>7}", "-")
                } else {
                    let blob = repo.read_object(entry.id).map_err(|error| anyhow!("{}", error))?;
                    if blob.kind != mrml_git::ObjectKind::Blob {
                        return Err(anyhow!("ls-tree file entry requires a blob object"));
                    }
                    blob_budget = blob_budget.checked_sub(blob.contents.len())
                        .ok_or_else(|| anyhow!("ls-tree blob sizes exceed listing bounds"))?;
                    format!("{:>7}", blob.contents.len())
                };
                (
                    format!("{:06o} {kind} {} {size}\t", entry.mode, entry.id),
                    entry.name.as_str(),
                    if nul { '\0' } else { '\n' },
                )
            }
        };
        if prefix.len() + name.len() + 1
            > mrml_git::MAX_DIFF_OUTPUT.saturating_sub(output.len())
        {
            return Err(anyhow!("ls-tree output exceeds listing bounds"));
        }
        output.try_push_str(&prefix).map_err(|_| anyhow!("ls-tree output allocation failed"))?;
        output.try_push_str(name).map_err(|_| anyhow!("ls-tree output allocation failed"))?;
        output.try_push(terminator).map_err(|_| anyhow!("ls-tree output allocation failed"))?;
    }
    if !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
        return Err(anyhow!("ls-tree output incomplete"));
    }
    Ok(())
}

struct RevParseDirectoryPair {
    common_first: bool,
    relative: [Option<bool>; 2],
}

// Admit precisely two named directory queries with at least one format marker.
// Operands belonging to other rev-parse forms never enter this grammar.
fn rev_parse_directory_pair(tail: &[Text]) -> Option<RevParseDirectoryPair> {
    if !(3..=4).contains(&tail.len()) {
        return None;
    }
    let mut args = tail.iter().map(Text::as_str).peekable();
    let mut active_relative = None;
    let mut common = [false; 2];
    let mut relative = [None; 2];

    for (common, relative) in common.iter_mut().zip(relative.iter_mut()) {
        let format = match args.peek().copied() {
            Some("--path-format=absolute") => Some(false),
            Some("--path-format=relative") => Some(true),
            _ => None,
        };
        if let Some(relative) = format {
            let _ = args.next();
            active_relative = Some(relative);
        }
        match args.next()? {
            "--git-common-dir" => {
                *common = true;
                *relative = active_relative;
            }
            "--git-dir" => *relative = active_relative,
            "--absolute-git-dir" => *relative = Some(false),
            _ => return None,
        }
    }
    if args.next().is_some() || common[0] == common[1] {
        return None;
    }
    Some(RevParseDirectoryPair { common_first: common[0], relative })
}

fn dispatch(cli: &Cli) -> Result<()> {
    let repository = cli.repository.as_deref();
    let tail: &[Text] = &cli.arguments;
    if cli.command.as_str() == "rev-parse" && let Some(pair) = rev_parse_directory_pair(tail) {
        check_worktree_query_environment()?;
        let [first, second] = Repository::git_directory_pair_at(
            repository.unwrap_or("."), pair.common_first, pair.relative,
        ).map_err(|error| anyhow!("{}", error))?;
        return mrml_runtime::write_stdout(format_args!("{first}\n{second}\n"))
            .map_err(|error| anyhow!("{}", error));
    }
    if cli.command.as_str() == "status" && let Some(mode) = inspection_status(tail).map_err(fatal_status_usage)? {
            // A clean release verdict requires a known external config and attribute scope.
            let global = mrml_runtime::environment_variable("GIT_CONFIG_GLOBAL");
            let null_config = global.as_deref() == Some("/dev/null") || (cfg!(windows) && global.as_deref() == Some("NUL"));
            if mrml_runtime::environment_variable("GIT_CONFIG_NOSYSTEM").as_deref() != Some("1")
                || mrml_runtime::environment_variable("GIT_ATTR_NOSYSTEM").as_deref() != Some("1")
                || !null_config {
                return Err(anyhow!("release status requires isolated Git config and attributes"));
            }
            let root = mrml_runtime::environment_variable("XDG_CONFIG_HOME")
                .or_else(|| mrml_runtime::environment_variable("HOME").map(|p| mrml_runtime::join_path(&p, ".config")))
                .ok_or_else(|| anyhow!("release status requires an explicit user config directory"))?;
            if !mrml_runtime::path_is_absolute(&root) { return Err(anyhow!("expected absolute user config directory")); }
            {
                for filename in ["git/attributes", "git/ignore"] {
                    #[cfg(target_os = "linux")]
                    let present = mrml_runtime::DirectoryCapability::open_root(&root)
                        .and_then(|dir| dir.try_open_regular(filename))
                        .map_err(|e| anyhow!("{}", e))?.is_some();
                    #[cfg(not(target_os = "linux"))]
                    let present = {
                    let path = mrml_runtime::join_path(&root, filename);
                    mrml_runtime::File::try_open_regular(&path).map_err(|e| anyhow!("{}",e))?.is_some()
                    };
                    if present {
                        return Err(anyhow!("unsupported user Git attributes or excludes"));
                    }
                }
            }
            if matches!(mode, InspectionStatus::Literal { .. }) {
                for key in ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"] {
                    if mrml_runtime::environment_variable(key).is_some() {
                        return Err(anyhow!("unsupported Git pathspec override"));
                    }
                }
            }
            for key in ["GIT_DIR","GIT_COMMON_DIR","GIT_WORK_TREE","GIT_INDEX_FILE","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_CONFIG_COUNT","GIT_CONFIG_PARAMETERS","GIT_ATTR_SOURCE","GIT_CONFIG_SYSTEM","GIT_NAMESPACE","GIT_REPLACE_REF_BASE"] {
                if mrml_runtime::environment_variable(key).is_some() { return Err(anyhow!("unsupported Git environment override")); }
            }
            let start = repository.unwrap_or(".");
            let text = match mode {
                InspectionStatus::Branch => Repository::short_branch_status_at(start),
                InspectionStatus::Literal { path, nul } => Repository::release_status_literal_at(start, path, nul),
                InspectionStatus::Porcelain { untracked, nul, v2: false, branch: true, .. } =>
                    Repository::release_porcelain_v1_branch_at(start, untracked, nul),
                InspectionStatus::Porcelain { untracked, nul, v2: false, branch: false, .. } =>
                    Repository::release_porcelain_with_options(start, untracked, nul),
                InspectionStatus::Porcelain { untracked, nul, exact_renames, show_stash, no_ahead_behind: true, .. } =>
                    Repository::release_porcelain_v2_without_ahead_behind_at(start, untracked, nul, exact_renames, show_stash),
                InspectionStatus::Porcelain { untracked, v2: true, branch, exact_renames: true, .. } =>
                    Repository::release_porcelain_v2_exact_renames_at(start, untracked, branch),
                InspectionStatus::Porcelain { untracked, v2: true, branch, no_renames: true, .. } =>
                    Repository::release_porcelain_v2_no_renames_at(start, untracked, branch),
                InspectionStatus::Porcelain { untracked, nul, v2: true, branch, show_stash, .. } =>
                    Repository::release_porcelain_v2_at(start, untracked, branch, nul, show_stash),
            }.map_err(|error| {
                if matches!(error, RepositoryError::InvalidStatusUntrackedMode) {
                    let _ = mrml_runtime::write_stderr(format_args!("fatal: {error}\n"));
                    mrml_runtime::exit_process(128);
                }
                anyhow!("status refused: {}", error)
            })?;
            if matches!(mode, InspectionStatus::Porcelain { nul: true, .. } | InspectionStatus::Literal { nul: true, .. }) {
                if !mrml_runtime::write_stdout_bytes(text.as_bytes()) {
                    return Err(anyhow!("incomplete status output"));
                }
            } else {
                mrml_runtime::write_stdout(format_args!("{}", text)).map_err(|e| anyhow!("{}", e))?;
            }
        return Ok(());
    }
    match cli.command.as_str() {
        "status" | "pulse" if tail.is_empty() => native_dashboard(repository),
        "help" | "--help" | "-h" if tail.is_empty() => {
            help();
            Ok(())
        }
        "--version" | "-V" if tail.is_empty() => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "doctor" if tail.is_empty() => {
            println!(
                "{} built-in object IDs, index, repository and status",
                "native".green().bold()
            );
            match native_repository(repository) {
                Ok(repo) => println!("{} {}", "repository".green().bold(), repo.worktree),
                Err(_) => println!("{} not inside a repository", "repository".yellow().bold()),
            }
            Ok(())
        }
        "init" => {
            let (format, paths) = match tail.split_first() {
                Some((option, paths)) if option == "--object-format=sha1" => {
                    (ObjectFormat::Sha1, paths)
                }
                Some((option, paths)) if option == "--object-format=sha256" => {
                    (ObjectFormat::Sha256, paths)
                }
                _ => (ObjectFormat::Sha256, tail),
            };
            if paths.len() > 1 {
                return Err(anyhow!("init accepts one directory"));
            }
            checked_positionals(paths)?;
            let path = paths
                .first()
                .map(Text::as_str)
                .or(repository)
                .unwrap_or(".");
            let initialized =
                Repository::init_with_format(path, format).map_err(|error| anyhow!("{}", error))?;
            println!(
                "Initialized empty MRML Git repository in {}",
                initialized.git_dir
            );
            Ok(())
        }
        "clone" if matches!(tail.len(), 1 | 2) => {
            checked_positionals(tail)?;
            native_clone(&tail[0], tail.get(1).map(Text::as_str))
        }
        "log" if matches!(tail, [format, decorate, count]
            if format == "--oneline" && decorate == "--decorate"
                && (count == "-20" || count.starts_with("--max-count="))) =>
        {
            for key in [
                "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
                "GIT_CONFIG_SYSTEM", "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE",
                "GIT_SHALLOW_FILE",
            ] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported recovery log environment override"));
                }
            }
            let start = repository.unwrap_or(".");
            let rows = if let Some(count) = tail[2].strip_prefix("--max-count=") {
                let limit = count
                    .parse::<usize>()
                    .ok()
                    .filter(|_| count.bytes().all(|byte| byte.is_ascii_digit()))
                    .ok_or_else(|| anyhow!("invalid recovery log --max-count"))?;
                Repository::recovery_log_with_limit_at(start, limit)
            } else {
                Repository::recovery_log_at(start)
            }
            .map_err(|error| anyhow!("recovery log refused: {}", error))?;
            if !mrml_runtime::write_stdout_bytes(rows.as_bytes()) {
                return Err(anyhow!("incomplete recovery log output"));
            }
            Ok(())
        }
        "log" if tail.first().is_some_and(|arg| matches!(arg.as_str(), "--format=%s" | "--format=%H%x09%s")) => {
            fn split_skip(args: &[Text]) -> (Option<&str>, &[Text]) {
                match args {
                    [flag, value, rest @ ..] if flag == "--skip" => (Some(value.as_str()), rest),
                    [flag, rest @ ..] if flag.starts_with("--skip=") => (flag.strip_prefix("--skip="), rest),
                    _ => (None, args),
                }
            }
            let (before_count, arguments) = split_skip(&tail[1..]);
            let (cap, options) = match arguments {
                [flag, cap, options @ ..] if matches!(flag.as_str(), "-n" | "--max-count") => (cap.as_str(), options),
                [cap, options @ ..] => (
                    cap.strip_prefix("--max-count=")
                        .or_else(|| cap.strip_prefix("-n"))
                        .or_else(|| cap.strip_prefix('-'))
                        .ok_or_else(|| anyhow!("expected --max-count=N, --max-count N, -n N, -nN, or -N"))?,
                    options,
                ),
                [] => return Err(anyhow!("expected --max-count=N, --max-count N, -n N, -nN, or -N")),
            };
            let (after_count, options) = split_skip(options);
            if before_count.is_some() && after_count.is_some() {
                return Err(anyhow!("short log accepts at most one --skip"));
            }
            let skip = before_count.or(after_count).map(|value| {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(anyhow!("expected a decimal --skip"));
                }
                value.parse::<usize>().map_err(|_| anyhow!("invalid log skip"))
            }).transpose()?.unwrap_or(0);
            let (first_parent, options) = match options {
                [flag, rest @ ..] if flag == "--first-parent" => (true, rest),
                _ => (false, options),
            };
            let (reference, nul) = match options {
                [] => ("HEAD", false),
                [flag] if flag == "-z" => ("HEAD", true),
                [reference] => (reference.as_str(), false),
                [flag, reference] if flag == "-z" => (reference.as_str(), true),
                _ => return Err(anyhow!("expected optional -z and branch after log count")),
            };
            if cap.is_empty() || !cap.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(anyhow!("expected a decimal log count"));
            }
            let limit = cap.parse::<usize>().map_err(|_| anyhow!("invalid log count"))?;
            check_exact_graph_query_environment()?;
            for key in ["GIT_CONFIG_SYSTEM", "GIT_NAMESPACE"] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported short log environment override"));
                }
            }
            let rows = Repository::short_subject_log_with_parent_selection_at(
                repository.unwrap_or("."), reference, skip, limit, tail[0] == "--format=%H%x09%s", nul, first_parent,
            )
                .map_err(|error| anyhow!("short log refused: {}", error))?;
            if !rows.is_empty() && !mrml_runtime::write_stdout_bytes(rows.as_bytes()) {
                return Err(anyhow!("incomplete short log output"));
            }
            Ok(())
        }
        "log" => {
            let count = tail.first().map(Text::as_str).unwrap_or("12");
            if tail.len() > 1 || count.parse::<usize>().is_err() {
                return Err(anyhow!("log accepts one numeric count"));
            }
            let limit = count
                .parse::<usize>()
                .map_err(|_| anyhow!("invalid log count"))?;
            let repository = native_repository(repository)?;
            let head = repository
                .head()
                .map_err(|error| anyhow!("{}", error))?
                .ok_or_else(|| anyhow!("no commits yet"))?;
            for (id, commit) in repository
                .history(head, limit)
                .map_err(|error| anyhow!("{}", error))?
            {
                println!(
                    "{} {}",
                    (&id.to_hex()[..12]).bright_yellow(),
                    commit.message.lines().next().unwrap_or("")
                );
                println!("  {}", commit.author.dimmed());
            }
            Ok(())
        }
        "diff" if tail.iter().take_while(|arg| *arg != "--").any(|arg| arg == "--summary") => {
            let end = tail.iter().position(|arg| arg == "--").unwrap_or(tail.len());
            let (options, selection) = tail.split_at(end);
            let mut staged = false;
            let mut no_renames = false;
            let mut exact_renames = false;
            let mut stat = false;
            let mut width = None;
            let mut name_width = None;
            let mut row_count = None;
            for option in options {
                let slot = match option.as_str() {
                    "--cached" | "--staged" => { staged = true; continue; }
                    "--summary" => continue,
                    "--no-renames" => { no_renames = true; continue; }
                    "--find-renames=100%" => { exact_renames = true; continue; }
                    "--stat" => { stat = true; continue; }
                    arg if arg.starts_with("--stat-width=") => &mut width,
                    arg if arg.starts_with("--stat-name-width=") => &mut name_width,
                    arg if arg.starts_with("--stat-count=") => &mut row_count,
                    _ => return Err(anyhow!("unsupported staged summary option: {}", option)),
                };
                let value = option.split_once('=').map_or("", |(_, value)| value);
                if slot.is_some() || value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(anyhow!("invalid staged stat limit: {}", option));
                }
                *slot = Some(value.parse::<usize>().map_err(|_| anyhow!("invalid staged stat limit: {}", option))?);
            }
            if !staged || no_renames == exact_renames || (!stat && [width, name_width, row_count].iter().any(Option::is_some)) {
                return Err(anyhow!("expected diff --cached [--stat] --summary with one explicit rename mode"));
            }
            let start = repository.unwrap_or(".");
            let paths = selection.get(1..).unwrap_or(&[]);
            let output = if stat {
                Repository::staged_diff_stat_summary_at(start, paths, width.unwrap_or(80), name_width, row_count, exact_renames)
            } else {
                Repository::staged_diff_summary_at(start, paths, exact_renames)
            }.map_err(|error| anyhow!("staged summary refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete staged summary output"));
            }
            Ok(())
        }
        "diff" if matches!(tail, [view, renames, filter, ..]
            if (view == "--name-status" || view == "--name-only") && renames == "--no-renames" && filter.starts_with("--diff-filter=")) =>
        {
            let statuses = tail[2].strip_prefix("--diff-filter=").unwrap();
            if statuses.is_empty() || !statuses.bytes().all(|status| matches!(status, b'A' | b'D' | b'M')) {
                return Err(anyhow!("diff-filter requires uppercase A, D or M"));
            }
            let (from, to, nul) = match &tail[3..] {
                [from, to] => (from, to, false),
                [flag, from, to] if flag == "-z" => (from, to, true),
                _ => return Err(anyhow!("expected [-z] FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID after diff-filter")),
            };
            check_worktree_query_environment()?;
            let output = Repository::compare_commit_name_status_at(repository.unwrap_or("."), from, to, nul)
                .map_err(|error| anyhow!("commit comparison refused: {}", error))?;
            let mut fields = output.as_str().split_inclusive(if nul { '\0' } else { '\n' });
            let mut selected = Text::new();
            while let Some(record) = fields.next() {
                // In NUL mode consume the path even when its status is excluded.
                let path = if nul {
                    fields.next().ok_or_else(|| anyhow!("incomplete commit comparison record"))?
                } else {
                    ""
                };
                if statuses.as_bytes().contains(&record.as_bytes()[0]) {
                    if tail[0] == "--name-status" {
                        selected.push_str(record);
                        selected.push_str(path);
                    } else if nul {
                        selected.push_str(path);
                    } else {
                        let (_, name) = record.split_once('\t')
                            .ok_or_else(|| anyhow!("incomplete commit comparison record"))?;
                        selected.push_str(name);
                    }
                }
            }
            if !selected.is_empty() && !mrml_runtime::write_stdout_bytes(selected.as_bytes()) {
                return Err(anyhow!("incomplete commit comparison"));
            }
            Ok(())
        }
        "diff" if matches!(tail, [view, renames, operands @ ..]
            if (view == "--name-only" || view == "--name-status") && renames == "--no-renames" && match operands {
                [from, to] => !from.starts_with('-') && !to.starts_with('-'),
                [nul, from, to] if nul == "-z" => !from.starts_with('-') && !to.starts_with('-'),
                [from, to, sep, _] if sep == "--" =>
                    !from.starts_with('-') && !to.starts_with('-'),
                [nul, from, to, sep, _] if nul == "-z" && sep == "--" =>
                    !from.starts_with('-') && !to.starts_with('-'),
                _ => false,
            }) =>
        {
            let (operands, path) = match &tail[2..] {
                [head @ .., sep, path] if sep == "--" => (head, Some(path)),
                head => (head, None),
            };
            let nul = operands.len() == 3;
            let from = &operands[operands.len() - 2];
            let to = &operands[operands.len() - 1];
            check_worktree_query_environment()?;
            let start = repository.unwrap_or(".");
            let output = if let Some(path) = path {
                Repository::compare_commit_under_path_at(start, from, to, nul, tail[0] == "--name-status", path)
            } else if tail[0] == "--name-only" {
                Repository::compare_commit_names_at(start, from, to, nul)
            } else {
                Repository::compare_commit_name_status_at(start, from, to, nul)
            }.map_err(|error| anyhow!("commit comparison refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete commit comparison"));
            }
            Ok(())
        }
        "diff" if tail.iter().take_while(|arg| *arg != "--").any(|arg| matches!(arg.as_str(), "--name-only" | "--name-status")) => {
            let end = tail.iter().position(|arg| arg == "--").unwrap_or(tail.len());
            let (options, selection) = tail.split_at(end);
            let name_only = options.iter().any(|arg| arg == "--name-only");
            let view = if name_only { "name-only" } else { "name-status" };
            let mut staged = false;
            let mut no_renames = false;
            let mut exact_renames = false;
            let mut nul = false;
            for option in options {
                match option.as_str() {
                    "--cached" | "--staged" => staged = true,
                    "--name-only" if name_only => {}
                    "--name-status" if !name_only => {}
                    "--no-renames" => no_renames = true,
                    "--find-renames=100%" => exact_renames = true,
                    "-z" => nul = true,
                    _ => return Err(anyhow!("unsupported staged {} option: {}", view, option)),
                }
            }
            if !staged || no_renames == exact_renames {
                return Err(anyhow!("expected staged {} with exactly one explicit rename mode", view));
            }
            let start = repository.unwrap_or(".");
            let paths = selection.get(1..).unwrap_or(&[]);
            let output = if name_only {
                Repository::staged_diff_name_only_at(start, paths, nul, exact_renames)
            } else {
                Repository::staged_diff_name_status_at(start, paths, nul, exact_renames)
            }
            .map_err(|error| anyhow!("staged {} refused: {}", view, error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete staged {} output", view));
            }
            Ok(())
        }
        "diff" if tail.iter().take_while(|arg| *arg != "--").any(|arg| arg == "--shortstat") => {
            let end = tail.iter().position(|arg| arg == "--").unwrap_or(tail.len());
            let (options, selection) = tail.split_at(end);
            let mut staged = false;
            let mut no_renames = false;
            let mut exact_renames = false;
            for option in options {
                match option.as_str() {
                    "--cached" | "--staged" => staged = true,
                    "--shortstat" => {}
                    "--no-renames" => no_renames = true,
                    "--find-renames=100%" => exact_renames = true,
                    _ => return Err(anyhow!("unsupported staged shortstat option: {}", option)),
                }
            }
            if !staged || no_renames == exact_renames {
                return Err(anyhow!("expected staged shortstat with exactly one explicit rename mode"));
            }
            let output = Repository::staged_diff_shortstat_at(
                repository.unwrap_or("."), selection.get(1..).unwrap_or(&[]), exact_renames,
            ).map_err(|error| anyhow!("staged shortstat refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete staged shortstat output"));
            }
            Ok(())
        }
        "diff" if tail.iter().take_while(|arg| *arg != "--").any(|arg| arg == "--numstat") => {
            let end = tail.iter().position(|arg| arg == "--").unwrap_or(tail.len());
            let (options, selection) = tail.split_at(end);
            let mut staged = false;
            let mut no_renames = false;
            let mut exact_renames = false;
            let mut nul = false;
            for option in options {
                match option.as_str() {
                    "--cached" | "--staged" => staged = true,
                    "--numstat" => {}
                    "--no-renames" => no_renames = true,
                    "--find-renames=100%" => exact_renames = true,
                    "-z" => nul = true,
                    _ => return Err(anyhow!("unsupported staged numstat option: {}", option)),
                }
            }
            if !staged || no_renames == exact_renames {
                return Err(anyhow!("expected staged numstat with exactly one explicit rename mode"));
            }
            let output = Repository::staged_diff_numstat_at(
                repository.unwrap_or("."), selection.get(1..).unwrap_or(&[]), nul, exact_renames,
            ).map_err(|error| anyhow!("staged numstat refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete staged numstat output"));
            }
            Ok(())
        }
        "diff" if tail.iter().take_while(|arg| *arg != "--").any(|arg| arg == "--raw") => {
            let end = tail.iter().position(|arg| arg == "--").unwrap_or(tail.len());
            let (options, selection) = tail.split_at(end);
            let mut staged = false;
            let mut full_ids = false;
            let mut no_renames = false;
            let mut exact_renames = false;
            let mut nul = false;
            for option in options {
                match option.as_str() {
                    "--cached" | "--staged" => staged = true,
                    "--raw" => {}
                    "--no-abbrev" => full_ids = true,
                    "--no-renames" => no_renames = true,
                    "--find-renames=100%" => exact_renames = true,
                    "-z" => nul = true,
                    _ => return Err(anyhow!("unsupported staged raw diff option: {}", option)),
                }
            }
            if !staged || !full_ids || no_renames == exact_renames {
                return Err(anyhow!("staged raw diff requires --cached, --no-abbrev and exactly one rename mode"));
            }
            let output = Repository::staged_diff_raw_at(
                repository.unwrap_or("."), selection.get(1..).unwrap_or(&[]), nul, exact_renames,
            ).map_err(|error| anyhow!("staged raw diff refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete staged raw diff output"));
            }
            Ok(())
        }
        #[cfg(windows)]
        "diff"
            if (tail.len() == 1 && tail[0] == "--cached")
                || matches!(tail, [flag, separator, ..]
                    if (flag == "--cached" || flag == "--staged") && separator == "--") =>
        {
            let paths = tail.get(2..).unwrap_or(&[]);
            let detail = Repository::staged_diff_detail_at(repository.unwrap_or("."), paths)
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{detail}"))
                .map_err(|_| anyhow!("diff output failed"))
        }
        "diff"
            if tail.first().is_some_and(|arg| {
                arg == "--stat"
                    || arg == "--cached"
                    || (arg == "--staged" && tail.get(1).is_some_and(|next| next == "--stat"))
            }) =>
        {
            let (staged, rest) = match tail {
                [flag, stat, rest @ ..]
                    if (flag == "--cached" || flag == "--staged") && stat == "--stat" =>
                {
                    (true, rest)
                }
                [stat, flag, rest @ ..]
                    if stat == "--stat" && (flag == "--cached" || flag == "--staged") =>
                {
                    (true, rest)
                }
                [stat, rest @ ..] if stat == "--stat" => (false, rest),
                _ => return Err(anyhow!("expected diff --stat or diff --cached --stat")),
            };
            let paths = match rest {
                [] => &[][..],
                [separator, paths @ ..] if separator == "--" => paths,
                _ => return Err(anyhow!("expected -- followed by literal relative paths")),
            };
            let start = repository.unwrap_or(".");
            let stat = if staged {
                Repository::staged_diff_stat_at(start, paths)
            } else {
                Repository::worktree_diff_stat_at(start, paths)
            }
            .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{stat}"))
                .map_err(|_| anyhow!("diff --stat output failed"))?;
            Ok(())
        }
        "diff" => {
            let start = repository.unwrap_or(".");
            #[cfg(windows)]
            {
                let selection = match tail {
                    [separator, paths @ ..] if separator == "--" => Some((false, paths)),
                    [revision, separator, paths @ ..] if revision == "HEAD" && separator == "--" => {
                        Some((true, paths))
                    }
                    _ => None,
                };
                if let Some((against_head, paths)) = selection {
                    let detail = Repository::linked_worktree_diff_at(start, paths, against_head)
                        .map_err(|error| anyhow!("{}", error))?;
                    return mrml_runtime::write_stdout(format_args!("{detail}"))
                        .map_err(|_| anyhow!("diff output failed"));
                }
            }
            let staged = tail.first().is_some_and(|argument| argument == "--staged");
            let paths = if staged { &tail[1..] } else { tail };
            checked_positionals(paths)?;
            let repo = match Repository::discover(start) {
                Ok(repo) => repo,
                #[cfg(windows)]
                Err(mrml_git::RepositoryError::UnsupportedLayout)
                    if tail.is_empty() || (tail.len() == 1 && tail[0] == "HEAD") =>
                {
                    let detail = Repository::linked_worktree_diff_at(start, &[], !tail.is_empty())
                        .map_err(|error| anyhow!("{}", error))?;
                    return mrml_runtime::write_stdout(format_args!("{detail}"))
                        .map_err(|_| anyhow!("diff output failed"));
                }
                Err(error) => return Err(anyhow!("{}", error)),
            };
            let diffs = repo
                .diff(staged, paths)
                .map_err(|error| anyhow!("{}", error))?;
            let mut remaining = mrml_git::MAX_DIFF_OUTPUT;
            for diff in diffs {
                let limit = remaining.checked_sub(1).ok_or_else(|| anyhow!("diff output limit exceeded"))?;
                let output = diff.unified(limit).ok_or_else(|| anyhow!("diff output limit exceeded"))?;
                remaining = limit - output.len();
                println!("{}", output);
            }
            Ok(())
        }
        "diff-ref" if !tail.is_empty() => {
            checked_positionals(tail)?;
            let diffs = native_repository(repository)?
                .diff_revision(&tail[0], &tail[1..])
                .map_err(|error| anyhow!("{}", error))?;
            let mut remaining = mrml_git::MAX_DIFF_OUTPUT;
            for diff in diffs {
                let limit = remaining.checked_sub(1).ok_or_else(|| anyhow!("diff output limit exceeded"))?;
                let output = diff.unified(limit).ok_or_else(|| anyhow!("diff output limit exceeded"))?;
                remaining = limit - output.len();
                println!("{}", output);
            }
            Ok(())
        }
        "merge-base" if tail.len() == 2 => {
            let result = check_exact_graph_query_environment().and_then(|()| {
                Repository::exact_merge_base_at(repository.unwrap_or("."), &tail[0], &tail[1])
                    .map_err(|error| anyhow!("{}", error))
            });
            match result {
                Ok(Some(base)) => {
                    mrml_runtime::write_stdout(format_args!("{base}\n")).map_err(|error| anyhow!("{}", error))?;
                    Ok(())
                }
                Ok(None) => mrml_runtime::exit_process(1),
                Err(error) => {
                    let _ = mrml_runtime::write_stderr(format_args!("fatal: merge-base query refused: {error}\n"));
                    mrml_runtime::exit_process(128);
                }
            }
        }
        "merge-base" => {
            let result = (|| {
                let [option, ancestor, descendant] = tail else {
                    return Err(anyhow!("merge-base requires --is-ancestor and two full commit IDs"));
                };
                if option != "--is-ancestor" {
                    return Err(anyhow!("merge-base requires --is-ancestor and two full commit IDs"));
                }
                check_exact_graph_query_environment()?;
                Repository::exact_ancestry_at(repository.unwrap_or("."), ancestor, descendant)
                    .map_err(|error| anyhow!("{}", error))
            })();
            match result {
                Ok(true) => Ok(()),
                Ok(false) => mrml_runtime::exit_process(1),
                Err(error) => {
                    let _ = mrml_runtime::write_stderr(format_args!("fatal: ancestry query refused: {error}\n"));
                    mrml_runtime::exit_process(128);
                }
            }
        }
        "rev-list" if matches!(tail, [first, second, _]
            if (first == "--first-parent" && second.starts_with("--max-count="))
                || (second == "--first-parent" && first.starts_with("--max-count="))) =>
        {
            check_exact_graph_query_environment()?;
            let limit = tail[..2].iter().find_map(|arg| arg.strip_prefix("--max-count="))
                .ok_or_else(|| anyhow!("missing list limit"))?;
            if limit.is_empty() || !limit.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(anyhow!("--max-count requires a nonnegative decimal integer"));
            }
            let limit = limit.parse::<usize>().map_err(|_| anyhow!("invalid list limit"))?;
            let ids = Repository::exact_first_parent_ids_at(repository.unwrap_or("."), &tail[2], limit)
                .map_err(|error| anyhow!("history listing refused: {}", error))?;
            let mut output = Text::new();
            for id in ids {
                output.push_str(&id.to_hex());
                output.push('\n');
            }
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete history listing"));
            }
            Ok(())
        }
        "rev-list" if matches!(tail, [first, second, _]
            if (first == "--count" && second.starts_with("--max-count="))
                || (second == "--count" && first.starts_with("--max-count=")))
            || matches!(tail, [first, second, rest @ ..]
                if ((first == "--count" && second == "--first-parent")
                    || (first == "--first-parent" && second == "--count"))
                    && (rest.len() == 1 || matches!(rest, [cap, _] if cap.starts_with("--max-count=")))) =>
        {
            check_worktree_query_environment()?;
            for key in ["GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS"] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported Git history environment override"));
                }
            }
            let revision = &tail[tail.len() - 1];
            let options = &tail[..tail.len() - 1];
            let mut limit = None;
            if let Some(cap) = options.iter().find_map(|arg| arg.strip_prefix("--max-count=")) {
                if cap.is_empty() || !cap.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(anyhow!("--max-count requires a nonnegative decimal integer"));
                }
                limit = Some(cap.parse::<usize>().map_err(|_| anyhow!("invalid count limit"))?);
            }
            let start = repository.unwrap_or(".");
            let count = if options.iter().any(|arg| arg == "--first-parent") {
                Repository::exact_first_parent_count_at(start, revision, limit)
            } else {
                Repository::limited_exact_commit_count_at(
                    start, revision, limit.ok_or_else(|| anyhow!("missing count limit"))?,
                )
            }.map_err(|error| anyhow!("history count refused: {}", error))?;
            println!("{count}");
            Ok(())
        }
        "rev-list" if tail.len() == 2 && tail[0] == "--count" => {
            checked_positionals(&tail[1..])?;
            let count = Repository::reachable_commit_count_at(repository.unwrap_or("."), &tail[1])
                .map_err(|e| anyhow!("{}", e))?
                .ok_or_else(|| anyhow!("count requires complete history"))?;
            println!("{count}");
            Ok(())
        }
        "show" if matches!(tail, [view, format, renames, selection, ..]
            if (view == "--name-only" || view == "--name-status") && format == "--format="
                && renames == "--no-renames" && selection == "--diff-merges=first-parent") =>
        {
            let (commit, nul) = match &tail[4..] {
                [commit] => (commit, false),
                [flag, commit] if flag == "-z" => (commit, true),
                _ => return Err(anyhow!("expected [-z] FULL_COMMIT_ID after --diff-merges=first-parent")),
            };
            check_worktree_query_environment()?;
            let output = Repository::first_parent_changed_files_at(
                repository.unwrap_or("."), commit, nul, tail[0] == "--name-status",
            ).map_err(|error| anyhow!("first-parent commit listing refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete first-parent commit listing"));
            }
            Ok(())
        }
        "show" if matches!(tail, [names, format, renames, ..]
            if format == "--format=" && (
                (names == "--name-only" && renames == "--no-renames")
                    || (names == "--name-status" && renames == "--find-renames=100%")
            )) =>
        {
            let name_status = tail[0] == "--name-status";
            let (commit, nul) = match &tail[3..] {
                [commit] => (commit, false),
                [flag, commit] if flag == "-z" => (commit, true),
                _ if name_status => return Err(anyhow!(
                    "expected show --name-status --format= --find-renames=100% [-z] FULL_COMMIT_ID"
                )),
                _ => return Err(anyhow!("expected show --name-only --format= --no-renames [-z] FULL_COMMIT_ID")),
            };
            check_worktree_query_environment()?;
            let start = repository.unwrap_or(".");
            let output = if name_status {
                Repository::commit_changed_name_status_at(start, commit, nul)
            } else {
                Repository::commit_changed_names_at(start, commit, nul)
            }.map_err(|error| anyhow!("commit name listing refused: {}", error))?;
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete commit name listing"));
            }
            Ok(())
        }
        "show" if tail.len() == 1 && tail[0].contains(':') => {
            checked_positionals(tail)?;
            let (revision, path) = tail[0].split_once(':').ok_or_else(|| anyhow!("expected revision:path"))?;
            if revision.is_empty() {
                return Err(anyhow!("expected explicit commit revision"));
            }
            let bytes = Repository::selected_blob_at(repository.unwrap_or("."), revision, path)
                .map_err(|e| anyhow!("{}", e))?;
            if !mrml_runtime::write_stdout_bytes(&bytes) {
                return Err(anyhow!("show output incomplete"));
            }
            Ok(())
        }
        "show" if tail.len() <= 1 => {
            checked_positionals(tail)?;
            let repository = native_repository(repository)?;
            let id = repository
                .resolve_revision(tail.first().map(Text::as_str).unwrap_or("HEAD"))
                .map_err(|error| anyhow!("{}", error))?;
            let commit = repository
                .read_commit(id)
                .map_err(|error| anyhow!("{}", error))?;
            println!("{} {}", "commit".yellow(), id);
            println!("{} {}", "Author:".dimmed(), commit.author);
            println!("{} {}", "Tree:".dimmed(), commit.tree);
            for parent in commit.parents {
                println!("{} {}", "Parent:".dimmed(), parent);
            }
            println!("\n{}", commit.message);
            Ok(())
        }
        "history" if tail.len() == 1 => {
            checked_positionals(tail)?;
            for (id, commit) in native_repository(repository)?
                .file_history(&tail[0], 256)
                .map_err(|error| anyhow!("{}", error))?
            {
                println!(
                    "{} {}",
                    &id.to_hex()[..12],
                    commit.message.lines().next().unwrap_or("")
                );
            }
            Ok(())
        }
        "blame" if tail.len() == 1 => {
            checked_positionals(tail)?;
            for line in native_repository(repository)?
                .blame(&tail[0])
                .map_err(|error| anyhow!("{}", error))?
            {
                println!(
                    "{} {:4} ({}) {}",
                    &line.commit.to_hex()[..12],
                    line.line_number,
                    line.author,
                    line.text.trim_end_matches('\n')
                );
            }
            Ok(())
        }
        "conflicts" if tail.is_empty() => {
            let paths = native_repository(repository)?
                .conflicted_paths()
                .map_err(|error| anyhow!("{}", error))?;
            if paths.is_empty() {
                println!("{}", "no unresolved conflicts".green());
            } else {
                for path in paths {
                    println!("{} {}", "conflict".red().bold(), path);
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        "worktree" if matches!(tail, [list, format] if list == "list" && format == "--porcelain") => {
            for key in ["GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_NAMESPACE"] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported worktree list environment override"));
                }
            }
            let rows = Repository::worktree_porcelain_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("worktree list refused: {}", error))?;
            if !mrml_runtime::write_stdout_bytes(rows.as_bytes()) {
                return Err(anyhow!("incomplete worktree list output"));
            }
            Ok(())
        }
        "symbolic-ref" => {
            let (short, quiet) = match tail {
                [head] if head == "HEAD" => (false, false),
                [flag, head] if flag == "--short" && head == "HEAD" => (true, false),
                [flag, head] if matches!(flag.as_str(), "-q" | "--quiet") && head == "HEAD" => (false, true),
                [first, second, head] if head == "HEAD"
                    && ((first == "--short" && matches!(second.as_str(), "-q" | "--quiet"))
                        || (second == "--short" && matches!(first.as_str(), "-q" | "--quiet"))) => (true, true),
                _ => return Err(anyhow!("symbolic-ref supports only a read-only HEAD query")),
            };
            check_worktree_query_environment()?;
            match Repository::symbolic_head_at(repository.unwrap_or("."), short)
                .map_err(|error| anyhow!("{}", error))?
            {
                Some(target) => println!("{}", target),
                None if quiet => mrml_runtime::exit_process(1),
                None => {
                    let _ = mrml_runtime::write_stderr(format_args!("fatal: ref HEAD is not a symbolic ref\n"));
                    mrml_runtime::exit_process(128);
                }
            }
            Ok(())
        }
        "branch" if tail.len() == 1 && tail[0] == "--show-current" => {
            if let Some(name) = Repository::branch_name_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?
            {
                println!("{}", name);
            }
            Ok(())
        }
        "branch" if tail.is_empty() => {
            let repository = native_repository(repository)?;
            let current = repository
                .current_branch()
                .map_err(|error| anyhow!("{}", error))?;
            for (name, id) in repository
                .branches()
                .map_err(|error| anyhow!("{}", error))?
            {
                if current.as_deref() == Some(&name) {
                    println!("{} {} {}", "*".green(), name, &id.to_hex()[..12]);
                } else {
                    println!("  {} {}", name, &id.to_hex()[..12]);
                }
            }
            Ok(())
        }
        "branch" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let id = native_repository(repository)?
                .create_branch(&tail[0], false)
                .map_err(|error| anyhow!("{}", error))?;
            println!("Created branch '{}' at {}", tail[0], &id.to_hex()[..12]);
            Ok(())
        }
        "branch" if tail.len() == 2 && tail[0] == "-d" => {
            checked_positionals(&tail[1..])?;
            native_repository(repository)?
                .delete_branch(&tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            println!("Deleted branch {}", tail[1]);
            Ok(())
        }
        "branch-delete" if tail.len() == 1 => {
            checked_positionals(tail)?;
            native_repository(repository)?
                .delete_branch(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("Deleted branch {}", tail[0]);
            Ok(())
        }
        "switch" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let id = native_repository(repository)?
                .switch_branch(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("Switched to branch '{}' at {}", tail[0], &id.to_hex()[..12]);
            Ok(())
        }
        "switch" if tail.len() == 2 && tail[0] == "-c" => {
            checked_positionals(&tail[1..])?;
            let id = native_repository(repository)?
                .create_branch(&tail[1], true)
                .map_err(|error| anyhow!("{}", error))?;
            println!(
                "Switched to a new branch '{}' at {}",
                tail[1],
                &id.to_hex()[..12]
            );
            Ok(())
        }
        "checkout" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let id = native_repository(repository)?
                .switch_branch(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("Switched to branch '{}' at {}", tail[0], &id.to_hex()[..12]);
            Ok(())
        }
        "checkout" if tail.len() == 2 && tail[0] == "-b" => {
            checked_positionals(&tail[1..])?;
            let id = native_repository(repository)?
                .create_branch(&tail[1], true)
                .map_err(|error| anyhow!("{}", error))?;
            println!(
                "Switched to a new branch '{}' at {}",
                tail[1],
                &id.to_hex()[..12]
            );
            Ok(())
        }
        "upstream" if tail.len() == 1 => {
            checked_positionals(tail)?;
            native_repository(repository)?
                .set_upstream(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("Branch now tracks {}", tail[0]);
            Ok(())
        }
        "publish" if tail.len() == 2 => {
            checked_positionals(tail)?;
            native_push(repository, &tail[0], Some(&tail[1]))?;
            native_repository(repository)?
                .set_upstream(&format!("{}/{}", tail[0], tail[1]))
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "merge" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let name = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_NAME")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_NAME"))
                .unwrap_or_else(|| "MRML User".into());
            let email = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_EMAIL")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_EMAIL"))
                .unwrap_or_else(|| "mrml@localhost".into());
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            match native_repository(repository)?
                .merge(&tail[0], &name, &email, timestamp)
                .map_err(|error| anyhow!("{}", error))?
            {
                MergeOutcome::UpToDate => println!("Already up to date."),
                MergeOutcome::FastForward(id) => println!("Fast-forward to {}", &id.to_hex()[..12]),
                MergeOutcome::Merged(id) => println!("Merge made commit {}", &id.to_hex()[..12]),
                MergeOutcome::Conflicts(count) => {
                    println!("Merge has {} conflict(s); resolve and commit", count)
                }
            }
            Ok(())
        }
        "rebase" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let name = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_NAME")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_NAME"))
                .unwrap_or_else(|| "MRML User".into());
            let email = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_EMAIL")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_EMAIL"))
                .unwrap_or_else(|| "mrml@localhost".into());
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            match native_repository(repository)?
                .rebase(&tail[0], &name, &email, timestamp)
                .map_err(|error| anyhow!("{}", error))?
            {
                RebaseOutcome::UpToDate => println!("Current branch is up to date."),
                RebaseOutcome::Rebased { count, head } => println!(
                    "Rebased {} commit(s); HEAD is {}",
                    count,
                    &head.to_hex()[..12]
                ),
                RebaseOutcome::Conflicts(count) => {
                    println!("Rebase stopped with {} conflict(s)", count)
                }
            }
            Ok(())
        }
        "cherry-pick" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let name = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_NAME")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_NAME"))
                .unwrap_or_else(|| "MRML User".into());
            let email = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_EMAIL")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_EMAIL"))
                .unwrap_or_else(|| "mrml@localhost".into());
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            match native_repository(repository)?
                .cherry_pick(&tail[0], &name, &email, timestamp)
                .map_err(|error| anyhow!("{}", error))?
            {
                MergeOutcome::Merged(id) => {
                    println!("Cherry-picked {} as {}", tail[0], &id.to_hex()[..12])
                }
                MergeOutcome::Conflicts(count) => {
                    println!("Cherry-pick has {} conflict(s); resolve and commit", count)
                }
                _ => return Err(anyhow!("unexpected cherry-pick outcome")),
            }
            Ok(())
        }
        "operation-abort" if tail.len() == 1 && tail[0] == "merge" => {
            let id = native_repository(repository)?
                .abort_merge()
                .map_err(|error| anyhow!("{}", error))?;
            println!("Aborted merge; restored {}", &id.to_hex()[..12]);
            Ok(())
        }
        "operation-abort" if tail.len() == 1 && tail[0] == "rebase" => {
            let id = native_repository(repository)?
                .abort_rebase()
                .map_err(|error| anyhow!("{}", error))?;
            println!("Aborted rebase; restored {}", &id.to_hex()[..12]);
            Ok(())
        }
        "operation-abort" if tail.len() == 1 && tail[0] == "cherry-pick" => {
            let id = native_repository(repository)?
                .abort_cherry_pick()
                .map_err(|error| anyhow!("{}", error))?;
            println!("Aborted cherry-pick; restored {}", &id.to_hex()[..12]);
            Ok(())
        }
        "stage" | "add" => {
            checked_positionals(require_arguments("stage", tail)?)?;
            #[cfg(windows)]
            Repository::stage_at(repository.unwrap_or("."), tail).map_err(|error| anyhow!("{}", error))?;
            #[cfg(not(windows))]
            native_repository(repository)?
                .stage(tail)
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "rm" => {
            checked_positionals(require_arguments("rm", tail)?)?;
            native_repository(repository)?
                .remove_paths(tail)
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "mv" if tail.len() == 2 => {
            checked_positionals(tail)?;
            native_repository(repository)?
                .move_path(&tail[0], &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "unstage" => {
            checked_positionals(require_arguments("unstage", tail)?)?;
            native_repository(repository)?
                .unstage(tail)
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "reset" if tail.is_empty() => {
            native_repository(repository)?
                .unstage_all()
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "reset" => {
            checked_positionals(tail)?;
            native_repository(repository)?
                .unstage(tail)
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        "restore" => {
            checked_positionals(require_arguments("restore", tail)?)?;
            native_repository(repository)?
                .restore(tail)
                .map_err(|error| anyhow!("{}", error))?;
            native_dashboard(repository)
        }
        #[cfg(windows)]
        "commit"
            if tail.first().map(Text::as_str) == Some("--verified-dual") && tail.len() == 5 =>
        {
            require_experimental_ssh()?;
            checked_positionals(&tail[1..])?;
            let allowed = read_file_text_bounded(&tail[3], 65536)
                .map_err(|_| anyhow!("cannot read trusted SSH signer"))?;
            let ssh = mrml_ssh::AllowedSigningKey::parse(&allowed)
                .map_err(|_| anyhow!("invalid trusted SSH signer"))?;
            let pq = read_file_bounded(&tail[4], mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES)
                .map_err(|_| anyhow!("cannot read trusted ML-DSA key"))?;
            let pq = pq[..]
                .try_into()
                .map_err(|_| anyhow!("invalid trusted ML-DSA public key length"))?;
            let id = Repository::commit_linked_dual(
                repository.unwrap_or("."),
                &tail[1],
                &tail[2],
                &ssh,
                pq,
            )
            .map_err(|e| anyhow!("{}", e))?;
            println!("committed verified dual signature {}", id);
            Ok(())
        }
        "commit" => {
            let mut sign = false;
            let mut message = None;
            let mut legacy_words = Vector::new();
            let mut index = 0usize;
            while index < tail.len() {
                match tail[index].as_str() {
                    "-S" | "--gpg-sign" | "--sign" => sign = true,
                    "-m" | "--message" => {
                        index += 1;
                        let value = tail
                            .get(index)
                            .ok_or_else(|| anyhow!("commit -m requires a message"))?;
                        if message.replace(value.clone()).is_some() {
                            return Err(anyhow!("commit accepts one message"));
                        }
                    }
                    value if value.starts_with('-') => {
                        return Err(anyhow!("unsupported commit option '{}'", value));
                    }
                    _ => legacy_words.push(tail[index].clone()),
                }
                index += 1;
            }
            if message.is_some() && !legacy_words.is_empty() {
                return Err(anyhow!("commit message cannot mix -m and positional words"));
            }
            let message = message.unwrap_or_else(|| join_words(&legacy_words));
            if message.is_empty() {
                return Err(anyhow!("commit requires a message"));
            }
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            let repo = native_repository(repository)?;
            let (name, email) = repository_identity(&repo)?;
            let sign = sign
                || repo
                    .config_value("commit", "gpgsign")
                    .ok()
                    .flatten()
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            let id = if sign {
                repository_signed_commit(&repo, &message, &name, &email, timestamp)?
            } else {
                repo.commit(&message, &name, &email, timestamp)
                    .map_err(|error| anyhow!("{}", error))?
            };
            println!("[{}] {}", (&id.to_hex()[..12]).bright_green(), message);
            Ok(())
        }
        "fetch" if tail.len() <= 1 => {
            checked_positionals(tail)?;
            native_fetch(
                repository,
                tail.first().map(Text::as_str).unwrap_or("origin"),
            )
        }
        "pull" => {
            let (remote, requested_branch) = parse_pull_arguments(tail)?;
            native_fetch(repository, remote)?;
            let repo = native_repository(repository)?;
            let branch = requested_branch
                .map(Into::into)
                .or_else(|| repo.current_branch().ok().flatten())
                .ok_or_else(|| anyhow!("pull requires a branch for detached HEAD"))?;
            let revision = format!("refs/remotes/{remote}/{branch}");
            match repo
                .fast_forward(&revision)
                .map_err(|error| anyhow!("fast-forward pull failed: {}", error))?
            {
                MergeOutcome::UpToDate => println!("Already up to date."),
                MergeOutcome::FastForward(id) => println!("Fast-forward to {}", &id.to_hex()[..12]),
                _ => return Err(anyhow!("unexpected pull outcome")),
            }
            Ok(())
        }
        "push" if tail.len() <= 2 => {
            checked_positionals(tail)?;
            native_push(
                repository,
                tail.first().map(Text::as_str).unwrap_or("origin"),
                tail.get(1).map(Text::as_str),
            )
        }
        "remote" if tail.is_empty() => {
            for (name, url) in native_repository(repository)?
                .remotes()
                .map_err(|error| anyhow!("{}", error))?
            {
                println!("{}\t{}", name, url);
            }
            Ok(())
        }
        "remote" if tail.len() == 3 && tail[0] == "add" => {
            checked_positionals(&tail[1..])?;
            native_repository(repository)?
                .set_remote(&tail[1], &tail[2], false)
                .map_err(|error| anyhow!("{}", error))
        }
        "remote" if tail.len() == 3 && tail[0] == "set-url" => {
            checked_positionals(&tail[1..])?;
            native_repository(repository)?
                .set_remote(&tail[1], &tail[2], true)
                .map_err(|error| anyhow!("{}", error))
        }
        "ssh" if tail.len() == 3 && tail[0] == "add" => {
            checked_positionals(&tail[1..2])?;
            SshRemote::parse(&tail[2]).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
            native_repository(repository)?
                .set_remote(&tail[1], &tail[2], false)
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "ssh" if tail.len() == 3 && tail[0] == "set" => {
            checked_positionals(&tail[1..2])?;
            SshRemote::parse(&tail[2]).map_err(|error| anyhow!("invalid SSH remote: {}", error))?;
            native_repository(repository)?
                .set_remote(&tail[1], &tail[2], true)
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "ssh" if tail.len() == 3 && tail[0] == "auth" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let _private = load_development_rsa_key(&tail[1])?;
            let host = read_file_text_bounded(&tail[2], 64 * 1024)
                .map_err(|_| anyhow!("cannot read SSH host key"))?;
            parse_rsa_public_line(&host)
                .map_err(|error| anyhow!("invalid SSH host key: {}", error))?;
            repo.set_config_value("ssh", "credentialProvider", "development-key-file")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("ssh", "developmentPrivateKeyFile", &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("ssh", "hostKey", &tail[2])
                .map_err(|error| anyhow!("{}", error))?;
            println!(
                "{} repository-local SSH credentials configured",
                "native".green().bold()
            );
            Ok(())
        }
        "ssh" if matches!(tail.len(), 1 | 2) && tail[0] == "info" => {
            let name = tail.get(1).map(Text::as_str).unwrap_or("origin");
            checked_positionals(&tail[1..])?;
            let (url, parsed) = ssh_remote(repository, name)?;
            print_ssh_remote(name, &url, &parsed);
            Ok(())
        }
        "ssh" if matches!(tail.len(), 1 | 2) && tail[0] == "check" => {
            let name = tail.get(1).map(Text::as_str).unwrap_or("origin");
            checked_positionals(&tail[1..])?;
            let (url, parsed) = ssh_remote(repository, name)?;
            print_ssh_remote(name, &url, &parsed);
            println!("{}", "checking read-only SSH access...".dimmed());
            let repo = native_repository(repository)?;
            let (key, host) = ssh_credentials(&repo)?;
            let refs = check_ssh(&parsed, &key, &host).map_err(|error| anyhow!("{}", error))?;
            println!(
                "{} authenticated; {} reference(s) advertised",
                "SSH access valid".green().bold(),
                refs
            );
            Ok(())
        }
        "signing" if tail.len() == 2 && tail[0] == "configure" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let _private = load_development_rsa_key(&tail[1])?;
            repo.set_config_value("gpg", "format", "ssh")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("user", "signingkey", "development-provider")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.ssh", "signerProvider", "development-key-file")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.ssh", "developmentPrivateKeyFile", &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            print_signing_status(repository)
        }
        "signing" if tail.len() == 3 && tail[0] == "configure" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let _private = load_development_rsa_key(&tail[1])?;
            let allowed = read_file_text_bounded(&tail[2], 64 * 1024)
                .map_err(|_| anyhow!("cannot read allowed signer"))?;
            parse_rsa_public_line(&allowed)
                .map_err(|error| anyhow!("invalid allowed signer: {}", error))?;
            repo.set_config_value("gpg", "format", "ssh")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("user", "signingkey", "development-provider")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.ssh", "signerProvider", "development-key-file")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.ssh", "developmentPrivateKeyFile", &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.ssh", "allowedSignersFile", &tail[2])
                .map_err(|error| anyhow!("{}", error))?;
            print_signing_status(repository)
        }
        "signing" if (2..=5).contains(&tail.len()) && tail[0] == "configure-openpgp" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let seed_path = tail[1].as_str();
            let public_key = tail
                .get(2)
                .map(Text::as_str)
                .unwrap_or(MRML_OPENPGP_PUBLIC_KEY);
            let fingerprint = tail
                .get(3)
                .map(Text::as_str)
                .unwrap_or(MRML_OPENPGP_FINGERPRINT);
            let digest = tail.get(4).map(Text::as_str).unwrap_or("sha512");
            let expected = OpenPgpFingerprint::parse_hex(fingerprint)
                .map_err(|error| anyhow!("invalid primary fingerprint: {}", error))?;
            let canonical_fingerprint = openpgp_fingerprint_text(expected);
            let digest = match digest {
                value if value.eq_ignore_ascii_case("sha256") => "sha256",
                value if value.eq_ignore_ascii_case("sha384") => "sha384",
                value if value.eq_ignore_ascii_case("sha512") => "sha512",
                value => {
                    return Err(anyhow!(
                        "unsupported OpenPGP digest '{}'; use sha256, sha384, or sha512",
                        value
                    ));
                }
            };
            let checked_public_path = if mrml_runtime::path_is_absolute(public_key) {
                public_key.into()
            } else {
                join_path(&repo.worktree, public_key)
            };
            let public = read_file_bounded(
                &checked_public_path,
                mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES,
            )
            .map_err(|_| anyhow!("cannot read OpenPGP public key"))?;
            let mut public_scratch = [0u8; mrml_openpgp::MAX_OPENPGP_PUBLIC_KEY_BYTES];
            let parsed_public = parse_public_key_ascii(&public, &mut public_scratch)
                .map_err(|error| anyhow!("invalid OpenPGP public key: {}", error))?;
            if parsed_public.fingerprint() != expected {
                return Err(anyhow!(
                    "OpenPGP public key fingerprint does not match requested fingerprint"
                ));
            }
            let checked_seed_path = if mrml_runtime::path_is_absolute(seed_path) {
                seed_path.into()
            } else {
                join_path(&repo.worktree, seed_path)
            };
            let mut seed_bytes = load_development_secret(&checked_seed_path, 32)?;
            if seed_bytes.len() != 32 {
                erase_secret(&mut seed_bytes);
                return Err(anyhow!("development OpenPGP seed must be exactly 32 bytes"));
            }
            let key =
                OpenPgpSigningKey::from_seed_bytes_and_public_key(&mut seed_bytes, parsed_public)
                    .map_err(|error| anyhow!("invalid OpenPGP private seed: {}", error));
            erase_secret(&mut seed_bytes);
            let _key = key?;
            repo.set_config_value("gpg", "format", "openpgp")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("user", "signingkey", &canonical_fingerprint)
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.openpgp", "privateSeedFile", seed_path)
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.openpgp", "signerProvider", "development-key-file")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.openpgp", "publicKeyFile", public_key)
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.openpgp", "allowedFingerprint", &canonical_fingerprint)
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("gpg.openpgp", "digestAlgorithm", digest)
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value(
                "gpg.openpgp",
                "keyNotAfter",
                if expected
                    == OpenPgpFingerprint::parse_hex(MRML_OPENPGP_FINGERPRINT)
                        .expect("checked MRML fingerprint")
                {
                    "1851111680"
                } else {
                    "none"
                },
            )
            .map_err(|error| anyhow!("{}", error))?;
            print_signing_status(repository)
        }
        "signing" if tail.len() == 1 && tail[0] == "auto" => {
            let repo = native_repository(repository)?;
            match repository_signature_format(&repo.commit_verification())? {
                GitSignatureFormat::Ssh => {
                    repository_ssh_signing_key(&repo)?;
                }
                GitSignatureFormat::OpenPgp => {
                    let _key = load_openpgp_signing_key(&repo)?;
                }
            }
            repo.set_config_value("commit", "gpgsign", "true")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("tag", "gpgsign", "true")
                .map_err(|error| anyhow!("{}", error))?;
            print_signing_status(repository)
        }
        "signing" if tail.len() == 1 && tail[0] == "status" => print_signing_status(repository),
        "signing" if tail.len() == 1 && tail[0] == "off" => {
            let repo = native_repository(repository)?;
            repo.set_config_value("commit", "gpgsign", "false")
                .map_err(|error| anyhow!("{}", error))?;
            repo.set_config_value("tag", "gpgsign", "false")
                .map_err(|error| anyhow!("{}", error))?;
            print_signing_status(repository)
        }
        "signing" if tail.len() == 2 && tail[0] == "verify" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let id = repo
                .resolve_revision(&tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            let format = repository_verify_commit(&repo.commit_verification(), id, false)?;
            println!(
                "{} commit {}",
                format!("valid {} signature", format).green().bold(),
                &id.to_hex()[..12]
            );
            Ok(())
        }
        "publish-dual" | "fetch-dual"
            if (cli.command.as_str() == "publish-dual" && tail.len() == 7)
                || (cli.command.as_str() == "fetch-dual" && tail.len() == 4) =>
        {
            require_experimental_ssh()?;
            checked_positionals(tail)?;
            let repo = native_repository(repository)?;
            let url = remote_url(&repo, &tail[0])?;
            let remote = HttpsRemote::parse(&url, repository_https_transport(&repo)?)
                .map_err(|e| anyhow!("{}", e))?;
            if repository_https_provider(&repo)?.as_deref() != Some("standard-input") {
                return Err(anyhow!(
                    "dual HTTPS transport requires an explicit standard-input provider"
                ));
            }
            let allowed = read_file_text_bounded(&tail[tail.len() - 2], 65536)
                .map_err(|_| anyhow!("cannot read trusted SSH signer"))?;
            let ssh = mrml_ssh::AllowedSigningKey::parse(&allowed)
                .map_err(|_| anyhow!("invalid trusted SSH signer"))?;
            let pq = read_file_bounded(
                &tail[tail.len() - 1],
                mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES,
            )
            .map_err(|_| anyhow!("cannot read trusted ML-DSA key"))?;
            let pq = pq[..]
                .try_into()
                .map_err(|_| anyhow!("invalid ML-DSA public key length"))?;
            let mut provider = StandardInputBearerProvider::read()?;
            let tips = if cli.command.as_str() == "publish-dual" {
                let oid = |s: &str| {
                    mrml_git::ObjectId::parse_for(repo.object_format(), s)
                        .ok_or_else(|| anyhow!("exact object ID required"))
                };
                mrml_git::publish_dual_https(
                    &repo,
                    &remote,
                    &tail[1],
                    oid(&tail[2])?,
                    [oid(&tail[3])?, oid(&tail[4])?],
                    &ssh,
                    pq,
                    &mut provider,
                )
                .map_err(|e| anyhow!("{}", e))?
            } else {
                mrml_git::fetch_dual_https(&repo, &remote, &tail[1], &ssh, pq, &mut provider)
                    .map_err(|e| anyhow!("{}", e))?
            };
            println!("dual commit {} notes {}", tips[0], tips[1]);
            Ok(())
        }
        "migrate-sha256" => migration_command(tail),
        "verify-mrml" => verify_mrml(tail),
        "notes" if tail.len() == 3 && tail[1] == "list" => {
            let reference = tail[0]
                .strip_prefix("--ref=")
                .ok_or_else(|| anyhow!("expected an explicit MRML proof notes ref"))?;
            checked_positionals(&tail[2..])?;
            let id = native_repository(repository)?
                .commit_proof_blob_id(reference, &tail[2])
                .map_err(|error| anyhow!("{}", error))?;
            println!("{}", id);
            Ok(())
        }
        "format-patch" | "am" | "verify-mailbox" => mailbox_command(cli.command.as_str(), tail, repository),
        "verify-dual" if tail.len() == 3 || (tail.len() == 4 && tail[0] == "--all") => {
            require_experimental_ssh()?;
            let all = tail.len() == 4;
            let tail = if all { &tail[1..] } else { tail };
            checked_positionals(tail)?;
            Repository::verify_selected_history_at(repository.unwrap_or("."), &tail[0], |repo, id| {
                if all && repo.is_shallow().map_err(|err| anyhow!("{}", err))? {
                    return Err(anyhow!("complete history required for --all"));
                }
                let allowed = read_file_text_bounded(&tail[1], 65536)
                    .map_err(|_| anyhow!("cannot read trusted SSH signer"))?;
                let ssh = mrml_ssh::AllowedSigningKey::parse(&allowed)
                    .map_err(|_| anyhow!("invalid trusted SSH signer"))?;
                let pq = read_file_bounded(&tail[2], mrml_crypto::ML_DSA_65_PUBLIC_KEY_BYTES)
                    .map_err(|_| anyhow!("cannot read trusted ML-DSA public key"))?;
                let pq = pq[..].try_into().map_err(|_| anyhow!("invalid ML-DSA public key length"))?;
                if all {
                    let commits = repo.reachable_commits(id).map_err(|err| anyhow!("{}", err))?;
                    for commit in &commits {
                        repo.verify_dual_commit(*commit, &ssh, pq)
                            .map_err(|err| anyhow!("commit {}: {}", commit, err))?;
                    }
                    println!("verified Ed25519 and ML-DSA-65 for {} reachable commits at {}", commits.len(), id);
                    return Ok(());
                }
                repo.verify_dual_commit(id, &ssh, pq).map_err(|err| anyhow!("{}", err))?;
                println!("valid Ed25519 and ML-DSA-65 signatures for commit {}", id);
                Ok(())
            })
            .map_err(|err| anyhow!("{}", err))?
        }
        "verify-commit" if matches!(tail, [flag, _] if flag == "--mrml-guide-p521") => {
            verify_guide_commit(repository.unwrap_or("."), &tail[1])
        }
        "verify-commit" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let (id, format) = Repository::verify_selected_history_at(
                repository.unwrap_or("."),
                &tail[0],
                |repo, id| repository_verify_commit(repo, id, true).map(|format| (id, format)),
            )
            .map_err(|error| anyhow!("{}", error))??;
            println!("valid {} signature for commit {}", format, id);
            Ok(())
        }
        "signing" if tail.len() == 2 && tail[0] == "verify-tag" => {
            checked_positionals(&tail[1..])?;
            let repo = native_repository(repository)?;
            let id = repo
                .resolve_revision(&tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            let format = repository_verify_tag(&repo, id)?;
            println!(
                "{} tag {}",
                format!("valid {} signature", format).green().bold(),
                tail[1]
            );
            Ok(())
        }
        "verify-tag" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let repo = native_repository(repository)?;
            let id = repo
                .resolve_revision(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            let format = repository_verify_tag(&repo, id)?;
            println!("valid {} signature for tag {}", format, tail[0]);
            Ok(())
        }
        "tag" if tail.is_empty() || tail.first().is_some_and(|arg| matches!(arg.as_str(), "-l" | "--list")) => {
            let names = checked_positionals(tail.get(1..).unwrap_or_default())?;
            if names.len() > 64 || names.iter().any(|name| {
                name.is_empty() || name.len() > 256 || name.bytes().any(|byte| matches!(byte, b'[' | b'\\'))
            }) {
                return Err(anyhow!("tag --list supports up to 64 patterns of 256 bytes with * and ?"));
            }
            for (name, _) in native_repository(repository)?
                .tags()
                .map_err(|error| anyhow!("{}", error))?
            {
                if names.is_empty() || names.iter().any(|pattern| tag_pattern_matches(pattern.as_bytes(), name.as_bytes())) {
                    println!("{}", name);
                }
            }
            Ok(())
        }
        "tag" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let repo = native_repository(repository)?;
            let auto = repo
                .config_value("tag", "gpgsign")
                .ok()
                .flatten()
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            let id = if auto {
                let (name, email) = repository_identity(&repo)?;
                let timestamp = mrml_runtime::unix_time_seconds()
                    .ok_or_else(|| anyhow!("system time is unavailable"))?;
                repository_signed_tag(&repo, &tail[0], &tail[0], &name, &email, timestamp)?
            } else {
                repo.create_tag(&tail[0])
                    .map_err(|error| anyhow!("{}", error))?
            };
            if auto {
                println!("Signed tag {} at {}", tail[0], &id.to_hex()[..12]);
            } else {
                println!("Tagged {} at {}", tail[0], &id.to_hex()[..12]);
            }
            Ok(())
        }
        "tag" if tail.len() == 4 && tail[0] == "-s" && (tail[1] == "-m" || tail[2] == "-m") => {
            let (tag, message) = if tail[1] == "-m" {
                (&tail[3], &tail[2])
            } else {
                (&tail[1], &tail[3])
            };
            checked_positionals(core::slice::from_ref(tag))?;
            if message.is_empty() || message.starts_with('-') {
                return Err(anyhow!("tag -s requires a nonempty -m message"));
            }
            let repo = native_repository(repository)?;
            let (name, email) = repository_identity(&repo)?;
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            let id = repository_signed_tag(&repo, tag, message, &name, &email, timestamp)?;
            println!("Signed tag {} at {}", tag, &id.to_hex()[..12]);
            Ok(())
        }
        "tag-sign" if tail.len() >= 2 => {
            checked_positionals(&tail[..1])?;
            let message = join_words(&tail[1..]);
            let repo = native_repository(repository)?;
            let (name, email) = repository_identity(&repo)?;
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            let id = repository_signed_tag(&repo, &tail[0], &message, &name, &email, timestamp)?;
            println!("Signed tag {} at {}", tail[0], &id.to_hex()[..12]);
            Ok(())
        }
        "rev-parse" if tail.len() == 1 && tail[0] == "--is-shallow-repository" => {
            check_worktree_query_environment()?;
            if mrml_runtime::environment_variable("GIT_SHALLOW_FILE").is_some() {
                return Err(anyhow!("unsupported Git repository environment override"));
            }
            let shallow = Repository::is_shallow_at(repository.unwrap_or(".")).map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{shallow}\n"))
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "rev-parse" if tail.iter().any(|arg| arg == "--git-path") => {
            let (name, relative) = match tail {
                [flag, name] if flag == "--git-path" => (name, None),
                [mode, flag, name] if flag == "--git-path" => {
                    let relative = match mode.as_str() {
                        "--path-format=absolute" => false,
                        "--path-format=relative" => true,
                        _ => return Err(anyhow!("unsupported git-path format")),
                    };
                    (name, Some(relative))
                }
                _ => return Err(anyhow!("expected one fixed git-path selector")),
            };
            check_worktree_query_environment()?;
            if mrml_runtime::environment_variable("GIT_INDEX_FILE").is_some() {
                return Err(anyhow!("unsupported Git repository environment override"));
            }
            let path = Repository::git_path_at(repository.unwrap_or("."), name, relative)
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{path}\n")).map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "rev-parse" if matches!(tail, [flag] if matches!(flag.as_str(), "--git-dir" | "--git-common-dir"))
            || matches!(tail, [format, flag]
                if (flag == "--git-dir" && matches!(format.as_str(), "--path-format=absolute" | "--path-format=relative"))
                    || (flag == "--git-common-dir" && format == "--path-format=relative")) =>
        {
            check_worktree_query_environment()?;
            let relative = (tail.len() == 2).then(|| tail[0] == "--path-format=relative");
            let common = tail.last().is_some_and(|flag| flag == "--git-common-dir");
            let path = Repository::git_directory_at(repository.unwrap_or("."), common, relative)
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{path}\n")).map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "rev-parse" if tail.len() == 1 && tail[0] == "--absolute-git-dir" => {
            check_worktree_query_environment()?;
            let path = Repository::absolute_git_dir_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{path}\n"))
                .map_err(|error| anyhow!("{}", error))
        }
        "rev-parse" if matches!(tail, [flag] if flag == "--show-ref-format") => {
            check_worktree_query_environment()?;
            let format = Repository::worktree_ref_format_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{format}\n"))
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "rev-parse" if matches!(tail, [first, second] if matches!(
            (first.as_str(), second.as_str()),
            ("--is-inside-work-tree", "--show-prefix") | ("--show-prefix", "--is-inside-work-tree")
        )) => {
            check_worktree_query_environment()?;
            let prefix = Repository::worktree_prefix_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?;
            let output = if tail[0] == "--is-inside-work-tree" {
                mrml_runtime::mrml_format!("true\n{prefix}\n")
            } else {
                mrml_runtime::mrml_format!("{prefix}\ntrue\n")
            };
            mrml_runtime::write_stdout(format_args!("{output}"))
                .map_err(|error| anyhow!("{}", error))
        }
        "rev-parse" if matches!(tail, [flag] if matches!(
            flag.as_str(),
            "--show-prefix" | "--show-cdup" | "--is-inside-work-tree"
                | "--is-bare-repository" | "--is-inside-git-dir"
                | "--show-toplevel" | "--show-object-format" | "--show-object-format=storage"
                | "--show-object-format=input" | "--show-object-format=output"
        )) || matches!(tail, [format, flag] if
            (format == "--path-format=absolute" && matches!(flag.as_str(), "--git-common-dir" | "--show-toplevel"))
                || (format == "--path-format=relative" && flag == "--show-toplevel")) =>
        {
            check_worktree_query_environment()?;
            let start = repository.unwrap_or(".");
            if matches!(tail, [format, flag]
                if format == "--path-format=relative" && flag == "--show-toplevel")
            {
                let prefix = Repository::worktree_prefix_at(start)
                    .map_err(|error| anyhow!("{}", error))?;
                let mut path = Text::new();
                for _ in prefix.bytes().filter(|&byte| byte == b'/') {
                    path.push_str("../");
                }
                if path.is_empty() {
                    path.push_str("./");
                }
                mrml_runtime::write_stdout(format_args!("{path}\n"))
                    .map_err(|error| anyhow!("{}", error))?;
            } else if tail[0] == "--show-toplevel" || tail.len() == 2 {
                let path = if tail.last().is_some_and(|flag| flag == "--git-common-dir") {
                    Repository::absolute_git_common_dir_at(start)
                } else {
                    Repository::worktree_root_at(start)
                }.map_err(|error| anyhow!("{}", error))?;
                #[cfg(windows)]
                let path = path.replace("\\", "/");
                println!("{}", path);
            } else if matches!(tail[0].as_str(),
                "--show-prefix" | "--show-cdup" | "--is-inside-work-tree"
                    | "--is-bare-repository" | "--is-inside-git-dir")
            {
                let prefix = Repository::worktree_prefix_at(start)
                    .map_err(|error| anyhow!("{}", error))?;
                match tail[0].as_str() {
                    "--show-prefix" => println!("{}", prefix),
                    "--show-cdup" => {
                        let mut up = Text::new();
                        for _ in prefix.bytes().filter(|&byte| byte == b'/') {
                            up.push_str("../");
                        }
                        println!("{}", up);
                    }
                    "--is-inside-work-tree" => println!("true"),
                    _ => println!("false"),
                }
            } else {
                let format = Repository::worktree_object_format_at(start)
                    .map_err(|error| anyhow!("{}", error))?;
                println!("{}", format);
            }
            Ok(())
        }
        "rev-parse" if matches!(tail, [first, second] if matches!(
            (first.as_str(), second.as_str()),
            ("--show-toplevel", "--show-prefix") | ("--show-prefix", "--show-toplevel")
        )) => {
            check_worktree_query_environment()?;
            let (root, prefix) = Repository::worktree_root_and_prefix_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?;
            #[cfg(windows)]
            let root = root.replace("\\", "/");
            let (first, second) = if tail[0] == "--show-toplevel" {
                (&root, &prefix)
            } else {
                (&prefix, &root)
            };
            let output = mrml_runtime::mrml_format!("{first}\n{second}\n");
            mrml_runtime::write_stdout(format_args!("{output}"))
                .map_err(|error| anyhow!("{}", error))
        }
        "rev-parse" if matches!(tail, [first, second] if matches!(
            (first.as_str(), second.as_str()),
            ("--is-bare-repository", "--is-inside-work-tree") | ("--is-inside-work-tree", "--is-bare-repository")
        )) => {
            check_worktree_query_environment()?;
            Repository::worktree_prefix_at(repository.unwrap_or("."))
                .map_err(|error| anyhow!("{}", error))?;
            let output = if tail[0] == "--is-bare-repository" {
                "false\ntrue\n"
            } else {
                "true\nfalse\n"
            };
            mrml_runtime::write_stdout(format_args!("{output}"))
                .map_err(|error| anyhow!("{}", error))
        }
        "rev-parse" if tail.iter().any(|arg| arg == "--abbrev-ref" || arg.starts_with("--abbrev-ref=")) => {
            rev_parse_abbreviated_head(repository, tail)
        }
        "rev-parse" if is_rev_parse_short(tail) => rev_parse_short(repository, tail),
        "rev-parse" if matches!(tail, [flag, selector] if flag == "--verify"
            && (selector.ends_with("^{tree}") || selector.ends_with("^{blob}")
                || selector.ends_with("^{object}") || selector.ends_with("^{}"))) =>
        {
            check_exact_graph_query_environment()?;
            let start = repository.unwrap_or(".");
            let id = if let Some(name) = tail[1].strip_suffix("^{}") {
                Repository::verified_exact_nontag_at(start, name)
            } else if let Some(name) = tail[1].strip_suffix("^{object}") {
                Repository::verified_exact_object_at(start, name)
            } else if let Some(name) = tail[1].strip_suffix("^{blob}") {
                Repository::verified_exact_blob_at(start, name)
            } else {
                Repository::verified_exact_tree_at(start, tail[1].strip_suffix("^{tree}").unwrap_or(&tail[1]))
            }.map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{id}\n")).map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "rev-parse" if matches!(tail, [verify, quiet, _]
            if verify == "--verify" && matches!(quiet.as_str(), "--quiet" | "-q")) =>
        {
            check_exact_graph_query_environment()?;
            let reference = tail[2].as_str();
            if !reference.starts_with("refs/") {
                return Err(anyhow!("quiet revision verification requires an exact local ref"));
            }
            let start = repository.unwrap_or(".");
            match Repository::verified_local_ref_at(start, reference, false)
                .map_err(|error| anyhow!("{}", error))? {
                Some((id, _)) => println!("{}", id),
                None => {
                    if Repository::local_ref_exists_at(start, reference)
                        .map_err(|error| anyhow!("{}", error))?
                    {
                        return Err(anyhow!("exact ref could not be resolved"));
                    }
                    rev_parse_missing(true);
                }
            }
            Ok(())
        }
        "rev-parse" if matches!(tail, [head] if head == "HEAD")
            || matches!(tail, [flag, _] if flag == "--verify") =>
        {
            let revision = &tail[tail.len() - 1..];
            checked_positionals(revision)?;
            let id = Repository::verified_revision_at(repository.unwrap_or("."), &revision[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("{}", id);
            Ok(())
        }
        "rev-parse" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let id = native_repository(repository)?
                .resolve_revision(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            println!("{}", id);
            Ok(())
        }
        "ls-files" if tail.first().is_some_and(|flag| flag == "--eol")
            || matches!(tail, [flag, sep, _] if flag == "-z" && sep == "--") =>
        {
            eol::list(native_repository(repository)?, tail)
        }
        "ls-files" if matches!(tail, [stage, nul, separator, _]
            if stage == "--stage" && nul == "-z" && separator == "--") =>
        {
            check_worktree_query_environment()?;
            for key in ["GIT_INDEX_FILE", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS",
                "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported Git index or pathspec override"));
                }
            }
            let output = Repository::exact_staged_index_row_at(repository.unwrap_or("."), &tail[3])
                .map_err(|error| anyhow!("{}", error))?;
            if !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("ls-files output incomplete"));
            }
            Ok(())
        }
        "ls-files" => {
            let (mut cached, mut stage, mut nul) = (false, false, false);
            for flag in tail {
                let enabled = match flag.as_str() {
                    "--cached" | "-c" => &mut cached,
                    "--stage" | "-s" => &mut stage,
                    "-z" => &mut nul,
                    _ => return Err(anyhow!("unsupported ls-files option or pathspec")),
                };
                if *enabled {
                    return Err(anyhow!("duplicate ls-files option"));
                }
                *enabled = true;
            }
            check_worktree_query_environment()?;
            if mrml_runtime::environment_variable("GIT_INDEX_FILE").is_some() {
                return Err(anyhow!("unsupported Git index override"));
            }
            let output = Repository::cached_index_listing_at(repository.unwrap_or("."), stage, nul)
                .map_err(|error| anyhow!("{}", error))?;
            if !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("ls-files output incomplete"));
            }
            Ok(())
        }
        "archive" if tail.len() >= 3 && tail[0] == "--format=tar" => {
            let prefix = tail[1].strip_prefix("--prefix=").ok_or_else(|| anyhow!("expected review archive prefix"))?;
            let bytes = Repository::review_tar_at(repository.unwrap_or("."), prefix, &tail[2], &tail[3..])
                .map_err(|e| anyhow!("review tar refused: {}", e))?;
            if !mrml_runtime::write_stdout_bytes(&bytes) { return Err(anyhow!("archive output incomplete")); }
            Ok(())
        }
        "ls-tree" if tail.len() >= 3 && tail[0] == "-r" && tail[1] == "--name-only" => {
            checked_positionals(&tail[2..3])?;
            let paths = match &tail[3..] {
                [] => &tail[3..],
                [sep, paths @ ..] if sep.as_str() == "--" => paths,
                _ => return Err(anyhow!("expected -- before review paths")),
            };
            if paths.len() > 128 || paths.iter().any(|path| path.len() > 4096
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
                || !path.bytes().all(|b| b.is_ascii_alphanumeric() || b" /._-".contains(&b))) {
                return Err(anyhow!("expected bounded literal review paths"));
            }
            let names = Repository::review_tree_names_at(repository.unwrap_or("."), &tail[2])
                .map_err(|error| anyhow!("{}", error))?;
            for name in names.lines() {
                if paths.is_empty() || paths.iter().any(|path| name == path.as_str()
                    || name.strip_prefix(path.as_str()).is_some_and(|suffix| suffix.starts_with('/'))) {
                    mrml_runtime::write_stdout(format_args!("{}\n", name)).map_err(|error| anyhow!("{}", error))?;
                }
            }
            Ok(())
        }
        "ls-tree" if tail.len() == 1 => {
            checked_positionals(tail)?;
            let repo = native_repository(repository)?;
            let id = repo
                .resolve_revision(&tail[0])
                .map_err(|error| anyhow!("{}", error))?;
            let object = repo.read_object(id).map_err(|error| anyhow!("{}", error))?;
            let (tree, format) = match object.kind {
                mrml_git::ObjectKind::Tree => (id, repo.object_format()),
                mrml_git::ObjectKind::Commit => (
                    repo.read_commit(id)
                        .map_err(|error| anyhow!("{}", error))?
                        .tree,
                    repo.object_format(),
                ),
                _ => return Err(anyhow!("ls-tree requires a tree or commit")),
            };
            let quote_high = repo.config_value("core", "quotepath")
                .map_err(|error| anyhow!("{}", error))?
                .is_none_or(|value| {
                    let value = value.split(['#', ';']).next().unwrap_or("").trim();
                    !["false", "no", "off", "0", ""].iter()
                        .any(|word| value.trim_matches('"').eq_ignore_ascii_case(word))
                });
            let object = repo
                .read_object(tree)
                .map_err(|error| anyhow!("{}", error))?;
            for entry in parse_tree_with_format(&object.contents, format)
                .map_err(|error| anyhow!("{}", error))?
            {
                let kind = repo
                    .read_object(entry.id)
                    .map_err(|error| anyhow!("{}", error))?
                    .kind;
                let quoted_name = text_tree_name(&entry.name, quote_high);
                println!(
                    "{:06o} {} {}\t{}",
                    entry.mode,
                    kind.name(),
                    entry.id,
                    quoted_name.as_deref().unwrap_or(&entry.name)
                );
            }
            Ok(())
        }
        "ls-tree" if tail.first().is_some_and(|flag| flag == "-d") => {
            let (projection, operands) = match &tail[1..] {
                [flag, rest @ ..] if matches!(flag.as_str(), "--name-only" | "--object-only" | "--long" | "-l") =>
                    (flag.as_str(), rest),
                operands => ("", operands),
            };
            let (nul, operands) = match operands {
                [flag, rest @ ..] if flag == "-z" => (true, rest),
                operands => (false, operands),
            };
            let (id, selected) = match operands {
                [id] => (id, &[][..]),
                [id, separator, names @ ..] if separator == "--" && !names.is_empty() => (id, names),
                _ => return Err(anyhow!("expected ls-tree -d [--name-only|--object-only|--long|-l] [-z] FULL_TREE_ID [-- NAME...]")),
            };
            let mode = match projection {
                "--name-only" => ExactTreeOutput::Names { nul },
                "--object-only" => ExactTreeOutput::ObjectIds { nul },
                "--long" | "-l" => ExactTreeOutput::Long { nul },
                _ => ExactTreeOutput::Records { nul },
            };
            list_exact_tree(repository.unwrap_or("."), id, mode, selected, true)
        }
        "ls-tree" if matches!(tail, [id, separator, ..] if !id.starts_with('-') && separator == "--") => {
            let (id, selected) = (&tail[0], &tail[2..]);
            if selected.is_empty() {
                return Err(anyhow!("expected ls-tree FULL_TREE_ID -- NAME..."));
            }
            list_exact_tree(repository.unwrap_or("."), id, ExactTreeOutput::Records { nul: false }, selected, false)
        }
        "ls-tree" if matches!(tail, [flag, _] if flag == "-z")
            || matches!(tail, [flag, _, separator, _, ..] if flag == "-z" && separator == "--") =>
        {
            let (id, selected) = match tail {
                [_, id] => (id, &[][..]),
                [_, id, separator, names @ ..] if separator == "--" && !names.is_empty() => (id, names),
                _ => return Err(anyhow!("expected ls-tree -z FULL_TREE_ID [-- NAME...]")),
            };
            list_exact_tree(repository.unwrap_or("."), id, ExactTreeOutput::Records { nul: true }, selected, false)
        }
        "ls-tree" if tail.first().is_some_and(|flag| flag == "--name-only") => {
            let (id, nul, selected) = match tail {
                [_, id] => (id, false, &[][..]),
                [_, flag, id] if flag == "-z" => (id, true, &[][..]),
                [_, flag, id, separator, names @ ..] if flag == "-z" && separator == "--" && !names.is_empty() =>
                    (id, true, names),
                [_, id, separator, names @ ..] if separator == "--" && !names.is_empty() =>
                    (id, false, names),
                _ => return Err(anyhow!("expected ls-tree --name-only [-z] FULL_TREE_ID [-- NAME...]")),
            };
            list_exact_tree(repository.unwrap_or("."), id, ExactTreeOutput::Names { nul }, selected, false)
        }
        "ls-tree" if matches!(tail, [long, ..] if matches!(long.as_str(), "--long" | "-l"))
            || matches!(tail, [flag, long, ..] if flag == "-z" && matches!(long.as_str(), "--long" | "-l")) =>
        {
            let (id, nul, selected) = match tail {
                [long, id] if matches!(long.as_str(), "--long" | "-l") => (id, false, &[][..]),
                [long, id, separator, names @ ..]
                    if matches!(long.as_str(), "--long" | "-l") && separator == "--" && !names.is_empty() =>
                    (id, false, names),
                [first, second, id] if first == "-z" || second == "-z" => (id, true, &[][..]),
                [first, second, id, separator, names @ ..]
                    if (first == "-z" || second == "-z") && separator == "--" && !names.is_empty() =>
                    (id, true, names),
                _ => return Err(anyhow!("expected ls-tree --long [-z] FULL_TREE_ID [-- NAME...]")),
            };
            list_exact_tree(repository.unwrap_or("."), id, ExactTreeOutput::Long { nul }, selected, false)
        }
        "ls-tree" if tail.first().is_some_and(|flag| flag == "--object-only") => {
            let (id, nul, selected) = match tail {
                [_, id] => (id, false, &[][..]),
                [_, flag, id] if flag == "-z" => (id, true, &[][..]),
                [_, flag, id, separator, names @ ..] if flag == "-z" && separator == "--" && !names.is_empty() =>
                    (id, true, names),
                [_, id, separator, names @ ..] if separator == "--" && !names.is_empty() =>
                    (id, false, names),
                _ => return Err(anyhow!("expected ls-tree --object-only [-z] FULL_TREE_ID [-- NAME...]")),
            };
            list_exact_tree(repository.unwrap_or("."), id, ExactTreeOutput::ObjectIds { nul }, selected, false)
        }
        #[cfg(any(windows, target_os = "linux"))]
        "cat-file" if tail.first().is_some_and(|arg|
            arg == "--batch-check" || arg.starts_with("--batch-check=")
        ) => {
            match tail {
                [flag] if flag == "--batch-check" => cat_file_batch(repository, false, false),
                [flag, delimiter] if flag == "--batch-check" && delimiter == "-Z" =>
                    cat_file_batch(repository, false, true),
                [flag] if flag == "--batch-check=%(objecttype) %(objectsize)" =>
                    cat_file_batch_with_format(repository, false, false, true),
                _ => Err(anyhow!("expected --batch-check [-Z] or the exact objecttype/objectsize format")),
            }
        }
        #[cfg(any(windows, target_os = "linux"))]
        "cat-file" if tail.first().is_some_and(|arg| arg == "--batch-command" || arg.starts_with("--batch-command=")) => {
            let nul = match tail {
                [flag] if flag == "--batch-command" => false,
                [flag, delimiter] if flag == "--batch-command" && delimiter == "-Z" => true,
                _ => return Err(anyhow!("expected cat-file --batch-command [-Z]")),
            };
            cat_file_batch_command(repository, nul)
        }
        #[cfg(any(windows, target_os = "linux"))]
        "cat-file" if tail.first().is_some_and(|arg| arg == "--batch" || arg.starts_with("--batch=")) => {
            let nul = match tail {
                [flag] if flag == "--batch" => false,
                [flag, delimiter] if flag == "--batch" && delimiter == "-Z" => true,
                _ => return Err(anyhow!("expected cat-file --batch [-Z]")),
            };
            cat_file_batch(repository, true, nul)
        }
        "cat-file" if matches!(tail, [flag, _] if flag == "-e") => {
            check_exact_graph_query_environment()?;
            Repository::verified_exact_object_at(repository.unwrap_or("."), &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "cat-file" if tail.len() == 2 && tail[0] == "-t" => {
            let kind = Repository::object_kind_at(repository.unwrap_or("."), &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            println!("{}", kind.name());
            Ok(())
        }
        "cat-file" if tail.first().is_some_and(|flag| flag == "-s")
            && tail.iter().skip(1).any(|arg| arg == "--exact-blob" || arg.starts_with("--exact-blob=")) =>
        {
            let id = match tail {
                [_, option, id] if option == "--exact-blob" => id,
                _ => return Err(anyhow!("expected cat-file -s --exact-blob FULL_BLOB_ID")),
            };
            check_exact_graph_query_environment()?;
            let size = Repository::verified_primary_blob_size_at(repository.unwrap_or("."), id)
                .map_err(|error| anyhow!("{}", error))?;
            mrml_runtime::write_stdout(format_args!("{size}\n"))
                .map_err(|error| anyhow!("{}", error))?;
            Ok(())
        }
        "cat-file" if matches!(tail, [kind, _] if kind == "blob") => {
            check_exact_graph_query_environment()?;
            let bytes = Repository::verified_primary_blob_bytes_at(repository.unwrap_or("."), &tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            if !mrml_runtime::write_stdout_bytes(&bytes) {
                return Err(anyhow!("cat-file output incomplete"));
            }
            Ok(())
        }
        "cat-file" if tail.len() == 2 => {
            let repo = native_repository(repository)?;
            let id = repo
                .resolve_revision(&tail[1])
                .map_err(|error| anyhow!("{}", error))?;
            let object = repo.read_object(id).map_err(|error| anyhow!("{}", error))?;
            match tail[0].as_str() {
                "-s" => println!("{}", object.contents.len()),
                "-p" => match object.kind {
                    mrml_git::ObjectKind::Tree => {
                        for entry in parse_tree_with_format(&object.contents, repo.object_format())
                            .map_err(|error| anyhow!("{}", error))?
                        {
                            let kind = repo
                                .read_object(entry.id)
                                .map_err(|error| anyhow!("{}", error))?
                                .kind;
                            println!(
                                "{:06o} {} {}\t{}",
                                entry.mode,
                                kind.name(),
                                entry.id,
                                entry.name
                            );
                        }
                    }
                    mrml_git::ObjectKind::Blob => {
                        if core::str::from_utf8(&object.contents).is_err() {
                            check_exact_graph_query_environment()?;
                            if mrml_git::ObjectId::parse_for(repo.object_format(), &tail[1]) != Some(id)
                                || object.contents.len() > mrml_git::MAX_DIFF_OUTPUT
                            {
                                return Err(anyhow!("binary cat-file -p requires a full blob ID within the output bound"));
                            }
                            let verified = Repository::verified_exact_object_at(
                                repository.unwrap_or("."), &tail[1],
                            ).map_err(|error| anyhow!("{}", error))?;
                            if verified != id {
                                return Err(anyhow!("cat-file blob identity changed"));
                            }
                        }
                        if !mrml_runtime::write_stdout_bytes(&object.contents) {
                            return Err(anyhow!("cat-file output incomplete"));
                        }
                    }
                    _ => {
                        let text = core::str::from_utf8(&object.contents)
                            .map_err(|_| anyhow!("cat-file -p cannot emit a binary object"))?;
                        mrml_runtime::mrml_print!("{}", text);
                    }
                },
                option => return Err(anyhow!("unsupported cat-file option '{}'", option)),
            }
            Ok(())
        }
        "show-ref" if matches!(tail, [flag] if flag == "--exclude-existing" || flag.starts_with("--exclude-existing=")) => {
            let prefix = tail[0].strip_prefix("--exclude-existing=").unwrap_or("");
            show_ref_exclude_existing(repository, prefix)
        }
        "show-ref" if tail.first().is_some_and(|flag| flag == "--exists") => {
            let reference = match &tail[1..] {
                [reference] if reference != "--" => reference,
                [separator, reference] if separator == "--" => reference,
                [] => return Err(anyhow!("--exists requires a reference")),
                _ => return Err(anyhow!("--exists requires exactly one reference")),
            };
            match Repository::local_ref_exists_at(repository.unwrap_or("."), reference) {
                Ok(true) => Ok(()),
                Ok(false) => {
                    let _ = mrml_runtime::write_stderr(format_args!("error: reference does not exist\n"));
                    mrml_runtime::exit_process(2)
                }
                Err(error) => {
                    let _ = mrml_runtime::write_stderr(format_args!("error: {error}\n"));
                    mrml_runtime::exit_process(1)
                }
            }
        }
        "show-ref" if is_show_ref_verification(tail) => show_ref_verify(repository, tail),
        "show-ref" => show_ref_listing(repository, tail),
        "for-each-ref" => {
            let (names_only, include_kind, patterns) = match tail {
                [format, patterns @ ..] if format == "--format=%(refname)" => (true, false, patterns),
                [format, patterns @ ..] if format == "--format=%(refname) %(objectname)" => (false, false, patterns),
                [format, patterns @ ..] if format == "--format=%(refname) %(objectname) %(objecttype)" =>
                    (false, true, patterns),
                _ => return Err(anyhow!("for-each-ref requires a supported ref inventory format")),
            };
            let (decimal, patterns) = match patterns {
                [flag, decimal, rest @ ..] if flag == "--count" => (Some(decimal.as_str()), rest),
                [option, rest @ ..] if option.starts_with("--count=") => (option.strip_prefix("--count="), rest),
                _ => (None, patterns),
            };
            let count = if let Some(decimal) = decimal {
                if decimal.is_empty() || !decimal.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(anyhow!("for-each-ref --count requires a nonnegative decimal"));
                }
                let count = decimal.parse::<usize>()
                    .map_err(|_| anyhow!("for-each-ref --count is too large"))?;
                (count != 0).then_some(count)
            } else {
                None
            };
            let inventory = Repository::ref_inventory_with_kind_at(repository.unwrap_or("."), patterns, include_kind)
                .map_err(|error| anyhow!("{}", error))?;
            let output = if names_only || count.is_some() {
                let mut output = Text::new();
                for row in inventory.lines().take(count.unwrap_or(usize::MAX)) {
                    let displayed = if names_only {
                        row.split_once(' ').ok_or_else(|| anyhow!("invalid ref inventory row"))?.0
                    } else {
                        row
                    };
                    output.try_push_str(displayed).and_then(|_| output.try_push('\n'))
                        .map_err(|_| anyhow!("ref inventory output exceeds available memory"))?;
                }
                output
            } else {
                inventory
            };
            if !output.is_empty() && !mrml_runtime::write_stdout_bytes(output.as_bytes()) {
                return Err(anyhow!("incomplete ref inventory output"));
            }
            Ok(())
        }
        "fsck" if matches!(tail, [mode] if mode == "--ref-graph") || matches!(tail, [mode, scope] if mode == "--ref-graph" && scope == "--current-worktree") => {
            for key in ["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_DIR", "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_INDEX_FILE"] {
                if mrml_runtime::environment_variable(key).is_some() {
                    return Err(anyhow!("unsupported repository override"));
                }
            }
            let count = Repository::check_ref_graph_at(repository.unwrap_or("."), tail.len() == 2).map_err(|e| anyhow!("{}", e))?;
            if tail.len() == 2 {
                println!("validated links from shared refs and selected worktree HEAD, index and reflogs");
            } else {
                println!("validated object links from {count} ref roots including HEAD, plus registered worktree HEADs, indexes and reflogs");
            }
            Ok(())
        }
        "fsck" if tail.len() == 1 && tail[0] == "--local-storage" => {
            for key in ["GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_COMMON_DIR","GIT_DIR"] {
                if mrml_runtime::environment_variable(key).is_some() { return Err(anyhow!("unsupported object store override")); }
            }
            let (loose,pairs) = native_repository(repository)?.check_object_storage(true).map_err(|e| anyhow!("{}", e))?;
            println!("validated {loose} loose object files and {pairs} pack/index pairs");
            Ok(())
        }
        "fsck" if tail.len() == 2 && tail[0] == "--commit-graph-at" => {
            let repo = native_repository(repository)?;
            let id = mrml_git::ObjectId::parse_for(repo.object_format(), &tail[1])
                .ok_or_else(|| anyhow!("expected full commit ID"))?;
            repo.validate_commit_tips(&[id]).map_err(|e| anyhow!("{}", e))?;
            println!("validated object links reachable from commit {id}");
            Ok(())
        }
        "fsck" if tail.len() == 2 && tail[0] == "--pack-pair" => {
            let repo = native_repository(repository)?;
            let checksum = mrml_git::ObjectId::parse_for(repo.object_format(), &tail[1])
                .ok_or_else(|| anyhow!("expected full pack checksum"))?;
            let count = repo.verify_named_pack(checksum).map_err(|e| anyhow!("{}", e))?;
            println!("validated {count} objects and matching index for pack {checksum}");
            Ok(())
        }
        "fsck" if tail.len() == 1 && tail[0] == "--loose-hashes" => {
            let n = native_repository(repository)?.check_loose_hashes().map_err(|e| anyhow!("{}", e))?;
            println!("validated {n} loose object hashes");
            Ok(())
        }
        "-c" if tail.len() == 8 && tail[0] == "gpg.format=ssh"
            && tail[1] == "-c" && tail[2] == "log.showSignature=false" && tail[3] == "-c"
            && tail[5] == "log" && tail[6] == "--format=%H %G? %GF" => {
            require_experimental_ssh()?;
            let path = tail[4].strip_prefix("gpg.ssh.allowedSignersFile=")
                .filter(|p| !p.is_empty() && p.len() <= 4096 && !p.chars().any(char::is_control))
                .ok_or_else(|| anyhow!("expected explicit allowed signers file"))?;
            let text = read_file_text_bounded(path, 65536).map_err(|_| anyhow!("cannot read allowed signer"))?;
            let key = mrml_ssh::AllowedSigningKey::parse(&text).map_err(|_| anyhow!("invalid allowed signer"))?;
            let fingerprint = key.ed25519_fingerprint().map_err(|_| anyhow!("expected Ed25519 signer"))?;
            let rows = Repository::verify_selected_history_at(repository.unwrap_or("."), &tail[7], |repo, id| -> Result<Text> {
                let mut rows = Text::new();
                for id in repo.log_commit_order(id).map_err(|e| anyhow!("{}", e))? {
                    let raw = repo.read_object(id).map_err(|e| anyhow!("{}", e))?;
                    let header = raw.contents.windows(2).position(|p| p == b"\n\n")
                        .ok_or_else(|| anyhow!("invalid commit headers"))?;
                    let signed = raw.contents[..header].split(|b| *b == b'\n')
                        .any(|line| line.starts_with(b"gpgsig ") || line.starts_with(b"gpgsig-sha256 "));
                    if signed {
                        repo.verify_commit_signature_with(id, GitSignatureFormat::Ssh, |payload, armor|
                            key.verify_git(payload, armor).map_err(|_| mrml_git::RepositoryError::Signing))
                            .map_err(|_| anyhow!("signature could not be verified with the selected trusted key for {}", id))?;
                        rows.push_str(&format!("{id} G {fingerprint}\n"));
                    } else {
                        rows.push_str(&format!("{id} N \n"));
                    }
                    if rows.len() > 8 * 1024 * 1024 { return Err(anyhow!("signature projection exceeds output limit")); }
                }
                Ok(rows)
            })
            .map_err(|error| anyhow!("{}", error))??;
            if !mrml_runtime::write_stdout_bytes(rows.as_bytes()) { return Err(anyhow!("incomplete signature output")); }
            Ok(())
        }
        "fsck" if tail.is_empty() => {
            let count = native_repository(repository)?
                .validate_reachable_refs()
                .map_err(|error| anyhow!("{}", error))?;
            println!("validated {} reachable reference tip(s)", count);
            Ok(())
        }
        "gc" | "repack" if tail.is_empty() => {
            let result = native_repository(repository)?
                .repack_local()
                .map_err(|error| anyhow!("{}", error))?;
            println!(
                "packed {} reachable object(s) as {}",
                result.object_count, result.pack_checksum
            );
            Ok(())
        }
        "gc" | "repack" => Err(anyhow!(
            "{} accepts no options or positional arguments",
            cli.command
        )),
        "stash" if tail.len() == 2 && tail[0] == "create" => {
            let repo = native_repository(repository)?;
            let (name, email) = repository_identity(&repo)?;
            let time = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time unavailable"))?;
            if let Some(id) = repo
                .checkpoint_stash(&tail[1], &name, &email, time)
                .map_err(|e| anyhow!("{}", e))?
            {
                println!("{}", id);
            }
            Ok(())
        }
        "stash" if tail.len() == 2 && tail[0] == "inspect-checkpoint" => {
            let repo = native_repository(repository)?;
            let id = mrml_git::ObjectId::parse_for(repo.object_format(), &tail[1])
                .ok_or_else(|| anyhow!("expected full checkpoint object ID"))?;
            let (base, staged, work) = repo.inspect_checkpoint(id).map_err(|e| anyhow!("{}", e))?;
            println!("checkpoint {id}\nbase {base}\nstaged-tree {staged}\nworktree-tree {work}");
            Ok(())
        }
        "stash" if tail.len() == 4 && tail[0] == "store" && tail[1] == "-m" => {
            let repo = native_repository(repository)?;
            let id = mrml_git::ObjectId::parse_for(repo.object_format(), &tail[3])
                .ok_or_else(|| anyhow!("invalid stash ID"))?;
            repo.store_checkpoint_stash(id)
                .map_err(|e| anyhow!("{}", e))
        }
        "stash" if tail.is_empty() || (tail.len() == 1 && tail[0] == "list") => {
            for (index, (id, commit)) in native_repository(repository)?
                .stash_list(256)
                .map_err(|error| anyhow!("{}", error))?
                .into_iter()
                .enumerate()
            {
                println!(
                    "stash@{{{}}}: {} {}",
                    index,
                    &id.to_hex()[..12],
                    commit.message.trim()
                );
            }
            Ok(())
        }
        "stash" if tail.len() == 1 && tail[0] == "pop" => {
            let id = native_repository(repository)?
                .stash_pop()
                .map_err(|error| anyhow!("{}", error))?;
            println!("Applied stash {}", &id.to_hex()[..12]);
            Ok(())
        }
        "stash" if !tail.is_empty() && tail[0] == "push" => {
            let message = join_words(&tail[1..]);
            let name = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_NAME")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_NAME"))
                .unwrap_or_else(|| "MRML User".into());
            let email = mrml_runtime::environment_variable("MRML_GIT_AUTHOR_EMAIL")
                .or_else(|| mrml_runtime::environment_variable("GIT_AUTHOR_EMAIL"))
                .unwrap_or_else(|| "mrml@localhost".into());
            let timestamp = mrml_runtime::unix_time_seconds()
                .ok_or_else(|| anyhow!("system time is unavailable"))?;
            let id = native_repository(repository)?
                .stash_push(&message, &name, &email, timestamp)
                .map_err(|error| anyhow!("{}", error))?;
            println!("Saved stash {}", &id.to_hex()[..12]);
            Ok(())
        }
        command => Err(anyhow!(
            "invalid arguments for '{}'; run mrml-git help",
            command
        )),
    }
}

fn chained_worktree_location(arguments: &[Text]) -> Result<Option<Text>> {
    let [_, first_switch, root, second_switch, child, command, first, second] = arguments else {
        return Ok(None);
    };
    if first_switch != "-C" || second_switch != "-C" || command != "rev-parse"
        || !matches!(
            (first.as_str(), second.as_str()),
            ("--show-toplevel", "--show-prefix") | ("--show-prefix", "--show-toplevel")
        )
    {
        return Ok(None);
    }

    let (directory, relative) = if root.is_empty() {
        (child.as_str(), "")
    } else {
        (root.as_str(), child.as_str())
    };
    let windows_drive = !cfg!(windows)
        || (directory.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && directory.as_bytes().get(1) == Some(&b':'));
    if !windows_drive || !mrml_runtime::path_is_absolute(directory)
        || directory.chars().any(char::is_control)
        || relative.contains(['\\', ':']) || relative.chars().any(char::is_control)
        || (!relative.is_empty() && relative.split('/').any(|part| matches!(part, "" | "..")))
    {
        return Err(anyhow!("expected one absolute -C directory with an empty -C or a relative subdirectory"));
    }
    // The ordinary worktree query canonicalizes and admits the resulting directory.
    let location = if relative.is_empty() {
        Text::from(directory)
    } else {
        join_path(directory, relative)
    };
    Ok(Some(location))
}

fn application_main() -> Result<()> {
    let arguments = mrml_runtime::command_arguments_preserving_empty();
    let chained_location = chained_worktree_location(&arguments)?;
    #[cfg(unix)]
    let arguments = if chained_location.is_some() {
        arguments
    } else {
        // Preserve the Unix argument behavior of commands outside this profile.
        arguments.into_iter().filter(|argument| !argument.is_empty()).collect::<Vector<_>>()
    };
    let mut cli = Cli::parse(arguments).map_err(|error| anyhow!("{}", error))?;
    if let Some(location) = chained_location {
        cli.repository = Some(location);
    }
    let result = dispatch(&cli).context("mrml-git");
    let verify_revision = cli.command == "rev-parse"
        && (cli.arguments.first().is_some_and(|arg| arg == "--verify")
            || is_rev_parse_short(&cli.arguments));
    let inspect_tag_kind = cli.command == "cat-file"
        && matches!(&cli.arguments[..], [flag, selector] if flag == "-t"
            && (selector.starts_with("refs/tags/") || selector.ends_with("^{commit}") || selector.ends_with("^{tag}"))
            && !selector.strip_suffix("^{commit}").or_else(|| selector.strip_suffix("^{tag}")).unwrap_or(selector).contains('^'));
    let verify_ref = cli.command == "show-ref"
        && (is_show_ref_verification(&cli.arguments)
            || cli.arguments.first().is_some_and(|arg| arg == "--exists"));
    if verify_revision || inspect_tag_kind || verify_ref {
        if let Err(error) = &result {
            let _ = mrml_runtime::write_stderr(format_args!("error: {error}\n"));
            mrml_runtime::exit_process(128);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_runtime::{join_path, process_id, remove_dir_all, temporary_directory, write_file};

    #[test]
    fn guide_verify_requires_a_full_plain_object_id() {
        let sha1 = "40b128b82293d377f9771eb6fd5e171d215fbeb8";
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(guide_commit_id(sha1));
        assert!(guide_commit_id(sha256));
        for selector in ["HEAD", &sha1[..39], "40b128b8", "HEAD^{commit}", "--other-key"] {
            assert!(!guide_commit_id(selector));
        }
    }

    fn invoke(repository: &str, command: &str, arguments: &[&str]) {
        dispatch(&Cli {
            repository: Some(repository.into()),
            command: command.into(),
            arguments: arguments
                .iter()
                .map(|argument| (*argument).into())
                .collect(),
        })
        .unwrap();
    }

    #[test]
    fn pull_accepts_only_the_exact_fast_forward_spelling() {
        let values = |parts: &[&str]| {
            parts
                .iter()
                .map(|part| Text::from(*part))
                .collect::<Vector<_>>()
        };
        let empty = values(&[]);
        assert_eq!(parse_pull_arguments(&empty).unwrap(), ("origin", None));
        let flag = values(&["--ff-only"]);
        assert_eq!(parse_pull_arguments(&flag).unwrap(), ("origin", None));
        let exact = values(&["--ff-only", "upstream", "main"]);
        assert_eq!(
            parse_pull_arguments(&exact).unwrap(),
            ("upstream", Some("main"))
        );
        assert!(parse_pull_arguments(&values(&["--rebase"])).is_err());
        assert!(parse_pull_arguments(&values(&["origin", "main", "extra"])).is_err());
    }

    #[test]
    fn ssh_requires_the_exact_experimental_switch() {
        assert!(!experimental_ssh_enabled(None));
        assert!(!experimental_ssh_enabled(Some("0")));
        assert!(!experimental_ssh_enabled(Some("true")));
        assert!(!experimental_ssh_enabled(Some("01")));
        assert!(experimental_ssh_enabled(Some("1")));
    }

    #[test]
    fn legacy_private_key_paths_are_not_automatic_credentials_or_signers() {
        let path = join_path(
            &temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-git-private-path-{}", process_id()),
        );
        let repository = Repository::init(&path).unwrap();
        repository
            .set_config_value("ssh", "privateKey", "/secret/legacy.pem")
            .unwrap();
        repository
            .set_config_value("ssh", "hostKey", "/secret/host.pub")
            .unwrap();
        repository
            .set_config_value("user", "signingkey", "/secret/signing.pem")
            .unwrap();
        repository
            .set_config_value("gpg.openpgp", "privateSeedFile", "/secret/seed")
            .unwrap();

        for error in [
            ssh_credentials(&repository).unwrap_err(),
            repository_ssh_signing_key(&repository).unwrap_err(),
            repository_openpgp_seed(&repository).unwrap_err(),
        ] {
            let rendered = format!("{}", error);
            assert!(!rendered.contains("/secret/"));
            assert!(rendered.contains("provider"));
        }
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn https_transport_and_provider_selection_are_exact_and_tokenless() {
        assert_eq!(parse_https_transport(None).unwrap(), HttpsTransport::Http2);
        assert_eq!(
            parse_https_transport(Some("h3-v2")).unwrap(),
            HttpsTransport::Http3V2
        );
        assert!(parse_https_transport(Some("HTTP/3")).is_err());
        let path = join_path(
            &temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-git-https-provider-{}", process_id()),
        );
        let repository = Repository::init_with_format(&path, ObjectFormat::Sha256).unwrap();
        repository
            .set_config_value("http", "token", &"a".repeat(64))
            .unwrap();
        assert_eq!(repository_https_provider(&repository).unwrap(), None);
        repository
            .set_config_value("http", "credentialProvider", "standard-input")
            .unwrap();
        assert_eq!(
            repository_https_provider(&repository).unwrap().as_deref(),
            Some("standard-input")
        );
        repository
            .set_config_value("http", "credentialProvider", "unix-v1")
            .unwrap();
        assert_eq!(
            repository_https_provider(&repository).unwrap().as_deref(),
            Some("unix-v1")
        );
        repository
            .set_config_value("http", "credentialProvider", "raw-token-file")
            .unwrap();
        let rendered = format!("{}", repository_https_provider(&repository).unwrap_err());
        assert!(!rendered.contains(&"a".repeat(64)));
        assert!(rendered.contains("provider"));
        remove_dir_all(&path).unwrap();
    }

    #[test]
    fn advertised_local_porcelain_dispatches_without_host_tools() {
        let path = join_path(
            &temporary_directory(),
            &mrml_runtime::mrml_format!("mrml-git-cli-{}", process_id()),
        );
        let repository = Repository::init(&path).unwrap();
        repository
            .set_config_value("commit", "gpgsign", "false")
            .unwrap();
        repository
            .set_config_value("tag", "gpgsign", "false")
            .unwrap();
        repository.set_config_value("gpg", "format", "ssh").unwrap();
        invoke(&path, "status", &[]);
        let tracked = join_path(&path, "tracked.txt");
        write_file(&tracked, b"base\n").unwrap();
        invoke(&path, "add", &["tracked.txt"]);
        invoke(&path, "commit", &["-m", "base"]);
        for (command, arguments) in [
            ("log", &["2"][..]),
            ("show", &["HEAD"][..]),
            ("history", &["tracked.txt"][..]),
            ("blame", &["tracked.txt"][..]),
            ("diff-ref", &["HEAD", "tracked.txt"][..]),
            ("conflicts", &[][..]),
            ("remote", &[][..]),
            ("signing", &["status"][..]),
            ("stash", &["list"][..]),
            ("rev-parse", &["HEAD"][..]),
            ("branch", &["--show-current"][..]),
            ("rev-parse", &["--verify", "HEAD"][..]),
            ("rev-parse", &["--verify", "HEAD^{commit}"][..]),
            ("rev-parse", &["--absolute-git-dir"][..]),
            ("ls-tree", &["-r", "--name-only", "HEAD"][..]),
            ("ls-tree", &["HEAD"][..]),
            ("cat-file", &["-t", "HEAD"][..]),
            ("cat-file", &["-s", "HEAD"][..]),
            ("cat-file", &["-p", "HEAD"][..]),
            ("show-ref", &[][..]),
            ("fsck", &[][..]),
        ] {
            invoke(&path, command, arguments);
        }
        write_file(&tracked, b"changed\n").unwrap();
        invoke(&path, "stage", &["tracked.txt"]);
        invoke(&path, "reset", &[]);
        invoke(&path, "restore", &["tracked.txt"]);
        invoke(&path, "branch", &["feature"]);
        invoke(&path, "checkout", &["main"]);
        invoke(&path, "branch", &["-d", "feature"]);
        invoke(&path, "switch", &["-c", "switch-created"]);
        invoke(&path, "switch", &["main"]);
        invoke(&path, "branch", &["-d", "switch-created"]);
        invoke(&path, "checkout", &["-b", "checkout-created"]);
        invoke(&path, "checkout", &["main"]);
        invoke(&path, "branch", &["-d", "checkout-created"]);
        invoke(&path, "remote", &["add", "backup", "host:repository.git"]);
        invoke(&path, "remote", &["set-url", "backup", "host:updated.git"]);
        invoke(&path, "tag", &["v1"]);
        invoke(&path, "tag", &[]);
        write_file(&tracked, b"stashed\n").unwrap();
        invoke(&path, "stash", &["push", "checkpoint"]);
        invoke(&path, "stash", &["pop"]);
        invoke(&path, "mv", &["tracked.txt", "renamed.txt"]);
        invoke(&path, "rm", &["renamed.txt"]);
        for command in ["gc", "repack"] {
            let result = dispatch(&Cli {
                repository: Some(path.clone()),
                command: command.into(),
                arguments: Vector::new(),
            });
            #[cfg(unix)]
            assert!(result.is_ok());
            #[cfg(windows)]
            assert!(result.is_err());
            let rejected = dispatch(&Cli {
                repository: Some(path.clone()),
                command: command.into(),
                arguments: Vector::from([Text::from("--all")]),
            })
            .unwrap_err();
            assert_eq!(
                format!("{}", rejected),
                format!("{} accepts no options or positional arguments", command)
            );
        }
        remove_dir_all(&path).unwrap();
    }
}

mrml_runtime::mrml_entrypoint!(application_main);
