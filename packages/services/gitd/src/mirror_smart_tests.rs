use super::*;
use mrml_gitd_edge::{
    AccessScopes, GitdAuthentication, GitdHttp3Server, GitdOperationLimits, RepositoryAccessPolicy,
    RepositoryProfile, TokenAuthority,
};
use mrml_http::{Header, RequestHead};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "file:http")
        .env("GIT_AUTHOR_NAME", "Mirror Fixture")
        .env("GIT_AUTHOR_EMAIL", "mirror@example.invalid")
        .env("GIT_COMMITTER_NAME", "Mirror Fixture")
        .env("GIT_COMMITTER_EMAIL", "mirror@example.invalid")
        .env("NO_PROXY", "127.0.0.1")
        .env("GIT_TRACE_PACKET", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "stock Git {:?}: {}", args.iter().find(|arg| !arg.starts_with('-')), String::from_utf8_lossy(&result.stderr));
    result.stdout
}

fn saved_snapshot(source: &Path, export: &Path, generation: u64, format: ObjectFormat) {
    let snapshot = export.join(format!("snapshot-{generation}"));
    fs::create_dir(&snapshot).unwrap();
    let admin = snapshot.join(".git");
    // Keep the SHA-1 fixture loose, as the released static reader expects
    // for ordinary small snapshots without the empty-tree fallback.
    let clone_mode = match format {
        ObjectFormat::Sha1 => "--no-hardlinks",
        ObjectFormat::Sha256 => "--no-local",
    };
    git(&snapshot, &["clone", "--mirror", clone_mode, source.to_str().unwrap(), ".git"]);
    let packed = git(source, &["for-each-ref", "--sort=refname", "--format=%(objectname) %(refname)"]);
    fs::write(admin.join("packed-refs"), &packed).unwrap();
    let mut canonical = String::new();
    for line in std::str::from_utf8(&packed).unwrap().lines() {
        use std::fmt::Write;
        let (id, name) = line.split_once(' ').unwrap();
        writeln!(canonical, "{name} {id}").unwrap();
    }
    let head = git(source, &["symbolic-ref", "HEAD"]);
    // Both fixtures exercise the hosted read path over prepared snapshots.
    // The statement is a fixture declaration, not a publisher credential.
    let statement = snapshot_statement_for_digest(
        "owner/mirror", format, generation, [0; 32], &canonical,
        std::str::from_utf8(&head).unwrap(),
    );
    fs::write(snapshot.join("verified.snapshot"), statement).unwrap();
    if format == ObjectFormat::Sha1 {
        git(&admin, &["update-server-info"]);
        let listing = admin.join("objects/info/packs");
        assert!(matches!(fs::read(&listing).unwrap().as_slice(), b"" | b"\n"));
        // The released loose-object publisher writes a zero-byte listing.
        fs::write(listing, b"").unwrap();
        assert!(!admin.join("objects/info/alternates").exists());
    }
}

struct Input<'a>(&'a [u8]);
impl BoundedRead for Input<'_> {
    fn remaining(&self) -> u64 { self.0.len() as u64 }
    fn read(&mut self, output: &mut [u8]) -> std::result::Result<usize, BackendError> {
        self.0.read(output).map_err(|_| BackendError::Storage)
    }
}

#[derive(Default)]
struct Output(Vec<u8>);
impl BoundedWrite for Output {
    fn remaining(&self) -> u64 { 1024 * 1024 - self.0.len() as u64 }
    fn write(&mut self, input: &[u8]) -> std::result::Result<(), BackendError> {
        if input.len() as u64 > self.remaining() {
            return Err(BackendError::ResourceLimit);
        }
        self.0.extend_from_slice(input);
        Ok(())
    }
}

type Edge = GitdHttp3Server<crate::SharedGitdRepositorySet>;

/// Converts only the disposable loopback exchange into the same request head
/// and bounded streams supplied to the edge by the hosted transport.
fn exchange(mut stream: TcpStream, edge: &mut Edge) -> (String, u16) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut fields = line.split_ascii_whitespace();
    let method = fields.next().unwrap();
    let target = fields.next().unwrap().to_owned();
    assert_eq!(fields.next(), Some("HTTP/1.1"));
    let mut request = RequestHead {
        method: method.into(),
        scheme: "https".into(),
        authority: "mirror.fixture.invalid".into(),
        target: target.as_str().into(),
        headers: Vector::new(),
    };
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" { break; }
        let (name, value) = header.trim_end().split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<usize>().unwrap();
        }
        request.headers.push(Header {
            name: name.to_ascii_lowercase().as_str().into(),
            value: value.trim().into(),
        });
    }
    assert!(length <= 1024 * 1024);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let mut output = Output::default();
    let response = if edge.is_mirror_target(&target) {
        edge.handle(&request)
    } else {
        let input = &mut Input(&body);
        match edge.prepare_smart_git(&request, input.remaining(), output.remaining()) {
            Ok((prepared, response)) => {
                edge.execute_prepared_smart_git(prepared, input, &mut output)
                    .unwrap_or_else(|error| panic!("ordinary stock Git request {target}: {error:?}, packet {:?}", String::from_utf8_lossy(&body)));
                response
            }
            Err(BackendError::Private | BackendError::NotFound) => {
                write!(stream, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                return (target, 404);
            }
            Err(error) => panic!("ordinary stock Git request {target}: {error:?}"),
        }
    };
    let bytes: &[u8] = if edge.is_mirror_target(&target) { &response.body } else { &output.0 };
    write!(stream, "HTTP/1.1 {} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n", response.status, bytes.len()).unwrap();
    for header in &response.headers {
        if !header.name.eq_ignore_ascii_case("content-length") {
            write!(stream, "{}: {}\r\n", header.name, header.value).unwrap();
        }
    }
    stream.write_all(b"\r\n").unwrap();
    stream.write_all(bytes).unwrap();
    (target, response.status)
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
}

struct Stop(Arc<AtomicBool>);
impl Drop for Stop {
    fn drop(&mut self) { self.0.store(true, Ordering::Release); }
}

fn fixture_root() -> Cleanup {
    let fixture = std::env::temp_dir().join(format!(
        "mrml-gitd-mirror-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
    ));
    fs::create_dir(&fixture).unwrap();
    Cleanup(fixture)
}

fn authenticated_edge(export: PathBuf, format: ObjectFormat) -> (Edge, String) {
    let identity = RepositoryIdentity::parse("owner/mirror").unwrap();
    let mirror = HostedMirror::open(identity.clone(), export, format).unwrap();
    let mut backend = crate::GitdRepositorySet::new().into_shared().unwrap();
    backend.mirror = Some(Arc::new(mirror));
    let mut edge = Edge::new(backend, 4096).unwrap();
    edge.configure_operation_limits(mrml_runtime::Shared::new(GitdOperationLimits::new(1, 1).unwrap()));
    let authority = TokenAuthority::new([17; 32]).unwrap();
    let now = mrml_runtime::unix_time_seconds().unwrap();
    // PublicRead deliberately tests the mirror-specific scoped-token requirement.
    let (mut token, record) = authority.issue(identity.clone(), AccessScopes::READ, now, now + 120, 1, "local fixture").unwrap();
    let token = token.reveal_once().unwrap();
    let authorization = format!("Authorization: Bearer {}", token.as_str());
    edge.configure_authentication(GitdAuthentication::new(
        authority,
        [RepositoryAccessPolicy { repository: identity, profile: RepositoryProfile::PublicRead, revocation_generation: 1 }].into(),
        [record].into(),
    ).unwrap());
    (edge, authorization)
}

type ObservedRequests = Vec<(String, u16)>;

fn serve_generations(mut edge: Edge, export: PathBuf) -> (String, Stop, thread::JoinHandle<ObservedRequests>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let remote = format!("http://{}/owner/mirror.git", listener.local_addr().unwrap());
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    let worker = thread::spawn(move || {
        let mut observed = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    observed.push(exchange(stream, &mut edge));
                    if observed.len() == 1 {
                        assert_eq!(observed[0].1, 302);
                        fs::write(export.join("pending"), b"2\n").unwrap();
                        fs::rename(export.join("pending"), export.join("active")).unwrap();
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(1)),
                Err(error) => panic!("{error}"),
            }
        }
        observed
    });
    (remote, Stop(stopped), worker)
}

#[test]
#[ignore = "requires the stock Git oracle on the disposable Arch loopback runner"]
fn stock_sha256_smart_clone_and_fetch_pin_generations() {
    let cleanup = fixture_root();
    let fixture = &cleanup.0;
    let source = fixture.join("source");
    let export = fixture.join("export");
    fs::create_dir(&export).unwrap();
    git(fixture, &["init", "--object-format=sha256", "--initial-branch=main", "source"]);
    fs::write(source.join("file"), b"one\n").unwrap();
    git(&source, &["add", "file"]);
    git(&source, &["commit", "-m", "first"]);
    git(&source, &["tag", "-a", "one", "-m", "annotated"]);
    git(&source, &["notes", "--ref", "fixture", "add", "-m", "fixture note"]);
    saved_snapshot(&source, &export, 1, ObjectFormat::Sha256);
    let first = git(&source, &["rev-parse", "HEAD"]);
    let first_raw = git(&source, &["cat-file", "commit", "HEAD"]);
    fs::write(source.join("file"), b"two\n").unwrap();
    git(&source, &["commit", "-am", "second"]);
    git(&source, &["tag", "-a", "two", "-m", "annotated"]);
    saved_snapshot(&source, &export, 2, ObjectFormat::Sha256);
    let second = git(&source, &["rev-parse", "HEAD"]);
    let second_raw = git(&source, &["cat-file", "commit", "HEAD"]);
    let tagged = git(&source, &["rev-parse", "refs/tags/two"]);
    fs::write(export.join("active"), b"1\n").unwrap();

    let (mut edge, authorization) = authenticated_edge(export.clone(), ObjectFormat::Sha256);
    let direct = |target: &str, with_token: bool| RequestHead {
        method: "GET".into(),
        scheme: "https".into(),
        authority: "mirror.fixture.invalid".into(),
        target: target.into(),
        headers: if with_token {
            [
                Header { name: "git-protocol".into(), value: "version=2".into() },
                Header { name: "authorization".into(), value: authorization.strip_prefix("Authorization: ").unwrap().into() },
            ].into()
        } else {
            [Header { name: "git-protocol".into(), value: "version=2".into() }].into()
        },
    };
    let discovery = "/owner/mirror.git/info/refs?service=git-upload-pack";
    let pinned = "/owner/mirror.git/generation/1/info/refs?service=git-upload-pack";
    let receive = "/owner/mirror.git/generation/1/info/refs?service=git-receive-pack";
    assert_eq!(edge.handle(&direct(discovery, false)).status, 404);
    assert!(matches!(edge.prepare_smart_git(&direct(pinned, true), 0, 4096), Err(BackendError::NotFound)));
    assert!(matches!(edge.prepare_smart_git(&direct(pinned, false), 0, 4096), Err(BackendError::Private)));
    assert!(matches!(edge.prepare_smart_git(&direct(receive, true), 0, 4096), Err(BackendError::Private)));
    let mut receive_post = direct("/owner/mirror.git/generation/1/git-receive-pack", true);
    receive_post.method = "POST".into();
    receive_post.headers.push(Header {
        name: "content-type".into(),
        value: "application/x-git-receive-pack-request".into(),
    });
    assert!(matches!(edge.prepare_smart_git(&receive_post, 4096, 4096), Err(BackendError::Private)));

    let (remote, stop, worker) = serve_generations(edge, export);
    git(fixture, &["-c", "protocol.version=2", "-c", &format!("http.extraHeader={authorization}"), "clone", &remote, "client"]);
    let client = fixture.join("client");
    assert_eq!(git(&client, &["rev-parse", "--show-object-format"]), b"sha256\n");
    assert_eq!(git(&client, &["rev-parse", "HEAD"]), first);
    assert_eq!(git(&client, &["cat-file", "commit", "HEAD"]), first_raw);
    git(&client, &["-c", "protocol.version=2", "-c", &format!("http.extraHeader={authorization}"), "fetch", "--tags", "origin"]);
    assert_eq!(git(&client, &["rev-parse", "HEAD"]), first);
    assert_eq!(git(&client, &["rev-parse", "origin/main"]), second);
    assert_eq!(git(&client, &["cat-file", "commit", "origin/main"]), second_raw);
    assert_eq!(git(&client, &["rev-parse", "refs/tags/two"]), tagged);
    assert_eq!(
        git(&client, &["cat-file", "tag", "refs/tags/two"]),
        git(&source, &["cat-file", "tag", "refs/tags/two"]),
    );
    let refs = git(fixture, &["-c", "protocol.version=2", "-c", &format!("http.extraHeader={authorization}"), "ls-remote", "--symref", &remote]);
    assert_eq!(refs, git(fixture, &["ls-remote", "--symref", source.to_str().unwrap()]));
    git(&client, &["fsck", "--strict"]);
    drop(stop);
    let observed = worker.join().unwrap();
    for generation in [1, 2] {
        assert!(observed.iter().any(|(target, status)| {
            *status == 200 && target.ends_with(&format!("/generation/{generation}/info/refs?service=git-upload-pack"))
        }));
        assert!(observed.iter().any(|(target, status)| {
            *status == 200 && target.ends_with(&format!("/generation/{generation}/git-upload-pack"))
        }));
    }
    eprintln!("stock Git routes observed: {observed:?}");
}

#[test]
#[ignore = "requires stock Git with HTTP support on the disposable Arch loopback runner"]
fn stock_sha1_loose_clone_and_fetch_pin_generations() {
    let cleanup = fixture_root();
    let fixture = &cleanup.0;
    let source = fixture.join("source");
    let export = fixture.join("export");
    fs::create_dir(&export).unwrap();
    git(fixture, &["init", "--object-format=sha1", "--initial-branch=main", "source"]);
    fs::write(source.join("file"), b"one\n").unwrap();
    git(&source, &["add", "file"]);
    git(&source, &["commit", "-m", "first"]);
    let first = git(&source, &["rev-parse", "HEAD"]);
    saved_snapshot(&source, &export, 1, ObjectFormat::Sha1);

    fs::write(source.join("file"), b"two\n").unwrap();
    git(&source, &["commit", "-am", "second"]);
    let second = git(&source, &["rev-parse", "HEAD"]);
    saved_snapshot(&source, &export, 2, ObjectFormat::Sha1);
    fs::write(export.join("active"), b"1\n").unwrap();

    let (mut edge, authorization) = authenticated_edge(export.clone(), ObjectFormat::Sha1);
    let mut request = RequestHead {
        method: "GET".into(),
        scheme: "https".into(),
        authority: "mirror.fixture.invalid".into(),
        target: "/owner/mirror.git/info/refs?service=git-upload-pack".into(),
        headers: Vector::new(),
    };
    assert_eq!(edge.handle(&request).status, 404);
    request.headers.push(Header {
        name: "authorization".into(),
        value: authorization.strip_prefix("Authorization: ").unwrap().into(),
    });
    request.target = "/owner/mirror.git/generation/1/HEAD".into();
    assert_eq!(edge.handle(&request).status, 404);

    let (remote, stop, worker) = serve_generations(edge, export);
    let header = format!("http.extraHeader={authorization}");
    git(fixture, &["-c", &header, "clone", "--no-tags", &remote, "client"]);
    let client = fixture.join("client");
    assert_eq!(git(&client, &["rev-parse", "--show-object-format"]), b"sha1\n");
    assert_eq!(git(&client, &["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert_eq!(git(&client, &["rev-parse", "HEAD"]), first);
    assert_eq!(git(&client, &["rev-parse", "origin/main"]), first);
    assert!(!client.join(".git/objects/info/alternates").exists());
    git(&client, &["fsck", "--full", "--strict"]);

    git(&client, &["-c", &header, "fetch", "--no-tags", "origin"]);
    assert_eq!(git(&client, &["rev-parse", "HEAD"]), first);
    assert_eq!(git(&client, &["rev-parse", "origin/main"]), second);
    assert_eq!(git(&client, &["rev-parse", "origin/main^"]), first);
    assert_eq!(
        git(&client, &["rev-list", "--objects", "--no-object-names", "origin/main"]),
        git(&source, &["rev-list", "--objects", "--no-object-names", "main"]),
    );
    git(&client, &["fsck", "--full", "--strict"]);

    drop(stop);
    let observed = worker.join().unwrap();
    let object_route = |generation: u64, tip: &[u8]| {
        let tip = std::str::from_utf8(tip).unwrap().trim_end();
        let (fanout, name) = tip.split_at(2);
        format!("/owner/mirror.git/generation/{generation}/objects/{fanout}/{name}")
    };
    assert_eq!(observed.first().map(|(_, status)| *status), Some(302));
    for (generation, tip) in [(1, &first), (2, &second)] {
        assert!(observed.iter().any(|(target, status)| {
            *status == 200 && target.ends_with(&format!("/generation/{generation}/info/refs?service=git-upload-pack"))
        }));
        assert!(observed.contains(&(object_route(generation, tip), 200)));
    }
    assert!(!observed.contains(&(object_route(2, &first), 200)));
    eprintln!("stock SHA-1 Git routes observed: {observed:?}");
}
