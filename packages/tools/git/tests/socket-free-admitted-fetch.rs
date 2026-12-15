use mrml_git::{HttpsPackError, HttpsRemote, HttpsTransport, ObjectFormat, ObjectId, PackOutput};
#[cfg(test)]
use mrml_git::InitialFetchMetadata;
use mrml_http::{
    HTTP2_CLIENT_PREFACE, Http2Frame, Http2FrameKind, Http2Server, TorH2Error, TorH2Policy,
    run_admitted_tor_h2,
};
use mrml_tls::{TlsError, TlsRecordStream, TlsServerConfig, TlsServerStream};
use mrml_tor::wire::{RELAY_BODY_LEN, RelayMessage};
use mrml_tor::{
    CircuitTransport, Connect, ConsumerDrainStatus, ConsumerSlot, ConsumerSlotStatus, Destination, Error,
    ExitAddressFamily, Isolation, RetirementStatus,
};
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::num::{NonZeroU16, NonZeroU64};
use std::path::Path;
#[cfg(not(test))]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[path = "ref-inventory-record.rs"]
mod ref_inventory_record;

const HOST: &str = "git-fixture.invalid";
const LIMIT: usize = 64 * 1024;
const URL: &str = "https://git-fixture.invalid/fixture/source.git";

struct MemoryEnd {
    send: SyncSender<Vec<u8>>,
    receive: Receiver<Vec<u8>>,
    pending: VecDeque<u8>,
    deadline: Instant,
    input_closed: Arc<AtomicBool>,
}

impl TlsRecordStream for MemoryEnd {
    fn read_exact(&mut self, output: &mut [u8]) -> Result<(), TlsError> {
        for byte in output {
            if self.pending.is_empty() {
                let delay = self.deadline.checked_duration_since(Instant::now()).ok_or(TlsError::Io)?;
                match self.receive.recv_timeout(delay) {
                    Ok(bytes) => self.pending.extend(bytes),
                    Err(RecvTimeoutError::Disconnected) => {
                        self.input_closed.store(true, Ordering::Relaxed);
                        return Err(TlsError::Io);
                    }
                    Err(RecvTimeoutError::Timeout) => return Err(TlsError::Io),
                }
            }
            *byte = self.pending.pop_front().ok_or(TlsError::Io)?;
        }
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TlsError> {
        if bytes.len() > LIMIT {
            return Err(TlsError::Io);
        }
        self.send.try_send(bytes.to_vec()).map_err(|_| TlsError::Io)
    }
}

#[derive(Clone, Copy)]
enum DrainDecision {
    Accept,
    #[cfg(not(test))]
    Abandon,
    Refuse,
    #[cfg(test)]
    Stale,
}

#[derive(Clone, Copy)]
enum FetchCase {
    #[cfg(not(test))]
    Full,
    #[cfg(not(test))]
    Incremental,
    FullWithTree,
    #[cfg(test)]
    InitialMetadata,
    #[cfg(test)]
    InitialMetadataWithWrongTree,
}

impl FetchCase {
    fn verifies_initial_tree(self) -> bool {
        match self {
            Self::FullWithTree => true,
            #[cfg(test)]
            Self::InitialMetadata | Self::InitialMetadataWithWrongTree => true,
            #[cfg(not(test))]
            Self::Full | Self::Incremental => false,
        }
    }
}

#[derive(Clone, Copy)]
enum H2Boundary {
    Match,
    DnsFamilyMatch,
    WrongDnsFamily,
    #[cfg(not(test))]
    WrongPort,
    #[cfg(not(test))]
    SendLimit,
    #[cfg(not(test))]
    PendingLimit,
}

impl H2Boundary {
    fn fetches(self) -> bool {
        matches!(self, Self::Match | Self::DnsFamilyMatch)
    }
}

struct Circuit<'a> {
    approved: Connect<'a, Instant>,
    expected_begin: &'static [u8],
    send: Option<SyncSender<Vec<u8>>>,
    receive: Receiver<Vec<u8>>,
    pending: VecDeque<u8>,
    peer: Option<JoinHandle<u8>>,
    drain_decision: Rc<Cell<Option<(DrainDecision, Isolation)>>>,
    #[cfg(test)]
    stale_drain_seen: Rc<Cell<bool>>,
    peer_joined: Rc<Cell<bool>>,
    connected: bool,
    stream: u16,
}

impl CircuitTransport for Circuit<'_> {
    type Time = Instant;

    fn authorizes(&self, request: &Connect<'_, Instant>) -> bool {
        self.approved.destination == request.destination
            && self.approved.isolation == request.isolation
            && self.approved.deadline == request.deadline
    }

    fn now(&mut self) -> Result<Instant, Error> {
        Ok(Instant::now())
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        // This fixture starts beyond Tor circuit cryptography.
        output.fill(1);
        Ok(())
    }

    fn poll_send(&mut self, deadline: Instant, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.approved.deadline);
        let send = self.send.as_ref().ok_or(Error::Unauthorized)?;
        match message.command {
            1 => {
                assert_eq!(self.stream, 0);
                assert_eq!(message.data, self.expected_begin);
                self.stream = message.stream;
            }
            2 => {
                assert!(self.connected);
                assert_eq!(message.stream, self.stream);
                match send.try_send(message.data.to_vec()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => return Ok(Poll::Pending),
                    Err(TrySendError::Disconnected(_)) => return Err(Error::Unavailable),
                }
            }
            _ => return Err(Error::Unavailable),
        }
        Ok(Poll::Ready(()))
    }

    fn poll_receive(&mut self, deadline: Instant, body: &mut [u8; RELAY_BODY_LEN]) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.approved.deadline);
        assert!(self.send.is_some() && self.stream != 0);
        let (command, data) = if !self.connected {
            self.connected = true;
            (4, Vec::new())
        } else {
            if self.pending.is_empty() {
                match self.receive.try_recv() {
                    Ok(bytes) => self.pending.extend(bytes),
                    Err(TryRecvError::Empty) => return Ok(Poll::Pending),
                    Err(TryRecvError::Disconnected) => {
                        RelayMessage { command: 3, stream: self.stream, data: &[6] }
                            .encode(body).unwrap();
                        return Ok(Poll::Ready(()));
                    }
                }
            }
            let count = self.pending.len().min(137);
            (2, self.pending.drain(..count).collect())
        };
        RelayMessage { command, stream: self.stream, data: &data }.encode(body).unwrap();
        Ok(Poll::Ready(()))
    }

    fn fence(&mut self) { self.send.take(); }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(self.send.is_none());
        let peer = self.peer.as_ref().unwrap();
        let Some((decision, acknowledged_isolation)) = self.drain_decision.get() else {
            return Ok(Poll::Pending);
        };
        if !peer.is_finished() {
            return Ok(Poll::Pending);
        }
        // A joined peer cannot release a current result on an older fixture operation's ACK.
        if acknowledged_isolation != self.approved.isolation {
            #[cfg(test)]
            self.stale_drain_seen.set(true);
            return Ok(Poll::Pending);
        }
        assert_eq!(self.peer.take().unwrap().join().unwrap(), 3);
        self.peer_joined.set(true);
        if matches!(decision, DrainDecision::Refuse) {
            return Err(Error::Unauthorized);
        }
        self.pending.clear();
        while self.receive.try_recv().is_ok() {}
        Ok(Poll::Ready(()))
    }
}

impl Drop for Circuit<'_> {
    fn drop(&mut self) {
        self.send.take();
        if let Some(peer) = self.peer.take() {
            self.peer_joined.set(matches!(peer.join(), Ok(3)));
        }
    }
}

fn tls_read_exact(tls: &mut TlsServerStream<MemoryEnd>, mut bytes: &mut [u8]) -> Result<(), TlsError> {
    while !bytes.is_empty() {
        let n = tls.read(bytes)?;
        if n == 0 { return Err(TlsError::Io); }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

fn frame(tls: &mut TlsServerStream<MemoryEnd>) -> Http2Frame {
    let mut encoded = vec![0; 9];
    tls_read_exact(tls, &mut encoded).unwrap();
    let len = usize::from(encoded[0]) * 65536 + usize::from(encoded[1]) * 256 + usize::from(encoded[2]);
    assert!(len <= 16_384);
    encoded.resize(9 + len, 0);
    tls_read_exact(tls, &mut encoded[9..]).unwrap();
    let (decoded, used) = Http2Frame::decode(&encoded).unwrap();
    assert_eq!(used, encoded.len());
    decoded
}

fn next_frame(tls: &mut TlsServerStream<MemoryEnd>, kind: Http2FrameKind) -> Http2Frame {
    for _ in 0..24 {
        let current = frame(tls);
        if current.kind == kind { return current; }
        assert!(matches!(current.kind, Http2FrameKind::Settings | Http2FrameKind::WindowUpdate));
    }
    panic!("expected HTTP/2 frame");
}

fn drain_peer(tls: &mut TlsServerStream<MemoryEnd>) {
    let mut discarded = [0; 512];
    for _ in 0..64 {
        match tls.read(&mut discarded) {
            Ok(0) | Err(TlsError::Io) => return,
            Ok(_) => {}
            Err(error) => panic!("unexpected TLS drain failure: {error:?}"),
        }
    }
    panic!("too many peer drain records");
}

fn serve(end: MemoryEnd, config: TlsServerConfig, transcript: &Path) -> u8 {
    #[cfg(not(test))]
    let accepted = TlsServerStream::accept_stream(end, &config);
    #[cfg(test)]
    let accepted = TlsServerStream::accept_readback_fixture(end, &config);
    let mut tls = accepted.unwrap();
    assert_eq!(tls.negotiated_protocol(), Some("h2"));
    let mut preface = [0; 24];
    tls_read_exact(&mut tls, &mut preface).unwrap();
    assert_eq!(&preface, HTTP2_CLIENT_PREFACE);
    assert_eq!(frame(&mut tls).kind, Http2FrameKind::Settings);
    let http = Http2Server::new();
    tls.write_all(&http.settings().unwrap()).unwrap();

    for request_index in 0..3 {
        let incoming = next_frame(&mut tls, Http2FrameKind::Headers);
        let request = http.request(&incoming).unwrap();
        assert_eq!(request.authority.as_str(), HOST);
        assert_eq!(request.scheme.as_str(), "https");
        assert!(request.headers.iter().any(|h| h.name.as_str()=="git-protocol" && h.value.as_str()=="version=2"));
        assert!(!request.headers.iter().any(|h| h.name.as_str()=="authorization"));
        let stream_id = incoming.stream_id;
        let (kind, payload) = if request_index == 0 {
            assert_eq!(request.method.as_str(), "GET");
            assert_eq!(request.target.as_str(), "/fixture/source.git/info/refs?service=git-upload-pack");
            assert_ne!(incoming.flags & 1, 0);

            let advertisement = read(transcript, "advertisement.pkt");
            ("application/x-git-upload-pack-advertisement", advertisement)
        } else {
            assert_eq!(request.method.as_str(), "POST");
            assert_eq!(request.target.as_str(), "/fixture/source.git/git-upload-pack");
            let mut body = Vec::new();
            for _ in 0..16 {
                let data = next_frame(&mut tls, Http2FrameKind::Data);
                assert_eq!(data.stream_id, stream_id);
                body.extend_from_slice(&data.payload);
                assert!(body.len() < 4096);
                if data.flags & 1 != 0 { break; }
            }
            let command = if request_index == 1 { "ls-refs" } else { "fetch" };
            assert_eq!(body, read(transcript, &format!("{command}-request.pkt")));
            ("application/x-git-upload-pack-result", read(transcript, &format!("{command}-response.pkt")))
        };
        tls.write_all(&http.response(stream_id, 200, &[("content-type", kind)], false).unwrap()).unwrap();
        for (i, chunk) in payload.chunks(137).enumerate() {
            let response = Http2Frame {
                kind: Http2FrameKind::Data,
                flags: u8::from((i + 1) * 137 >= payload.len()),
                stream_id,
                payload: chunk.iter().copied().collect(),
            };
            tls.write_all(&response.encode().unwrap()).unwrap();
        }
    }
    drain_peer(&mut tls);
    3
}

struct FetchResult {
    refs: mrml_git::HttpsRefAdvertisement,
    objects: mrml_runtime::Vector<mrml_git::PackObject>,
    bytes: u64,
    discarded: Rc<Cell<bool>>,
}

impl Drop for FetchResult {
    fn drop(&mut self) {
        self.discarded.set(true);
    }
}

type DrainedFetchObserver<'a> = dyn Fn(&FetchResult, ObjectId) + 'a;

fn run(
    transcript: &Path,
    ca: &Path,
    format: ObjectFormat,
    label: u64,
    decision: DrainDecision,
    fetch_case: FetchCase,
    boundary: H2Boundary,
) {
    run_observing_plan(transcript, ca, format, label, decision, fetch_case, boundary, None);
}

fn run_observing_plan(
    transcript: &Path,
    ca: &Path,
    format: ObjectFormat,
    label: u64,
    decision: DrainDecision,
    fetch_case: FetchCase,
    boundary: H2Boundary,
    observe: Option<&DrainedFetchObserver<'_>>,
) {
    let tip = read(transcript, "tip.txt");
    let tip = ObjectId::parse_for(format, std::str::from_utf8(&tip).unwrap().trim_end()).unwrap();
    #[cfg(not(test))]
    let have = matches!(fetch_case, FetchCase::Incremental).then(|| {
        let hex = read(transcript, "have.txt");
        ObjectId::parse_for(format, std::str::from_utf8(&hex).unwrap().trim_end()).unwrap()
    });
    #[cfg(test)]
    let have = None;
    if fetch_case.verifies_initial_tree() {
        assert!(!transcript.join("have.txt").exists());
        assert!(
            !read(transcript, "fetch-request.pkt")
                .windows(5)
                .any(|part| part == b"have ")
        );
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let remote = HttpsRemote::parse(URL, HttpsTransport::Http2).unwrap();
    let default = Destination::new(&remote.host, NonZeroU16::new(remote.port).unwrap()).unwrap();
    let (destination, expected_begin): (_, &[u8]) = match boundary {
        H2Boundary::DnsFamilyMatch | H2Boundary::WrongDnsFamily => (
            default.with_exit_address_family(ExitAddressFamily::Ipv6Only).unwrap(),
            b"git-fixture.invalid:443\0\x00\x00\x00\x03",
        ),
        _ => (default, b"git-fixture.invalid:443\0"),
    };
    let isolation = Isolation(NonZeroU64::new(label).unwrap());
    let slot = ConsumerSlot::new(destination, isolation);
    let request = Connect { destination, isolation, deadline };
    let attempts = Cell::new(0);
    let refused = slot.connect::<Circuit<'_>>(request, |_| {
        attempts.set(attempts.get() + 1);
        Err(Error::Unavailable)
    });
    assert!(matches!(refused, Err(Error::Unavailable)));
    assert_eq!(attempts.get(), 1);

    let (send_limit, pending_poll_limit) = match boundary {
        #[cfg(not(test))]
        H2Boundary::SendLimit => (0, 1024),
        #[cfg(not(test))]
        H2Boundary::PendingLimit => (LIMIT, 0),
        _ => (LIMIT, 1024),
    };
    let config = boundary.fetches().then(|| {
        let mut chain = std::fs::read(ca.join("server.pem")).unwrap();
        chain.extend_from_slice(&std::fs::read(ca.join("ca.pem")).unwrap());
        TlsServerConfig::from_pem(&chain, &std::fs::read(ca.join("server.key")).unwrap())
            .unwrap()
            .with_protocols(&["h2"])
            .unwrap()
    });
    let drain_decision = Rc::new(Cell::new(None));
    #[cfg(test)]
    let stale_drain_seen = Rc::new(Cell::new(false));
    let peer_joined = Rc::new(Cell::new(false));
    let peer_input_closed = Arc::new(AtomicBool::new(false));
    assert_eq!(slot.drain_status(), ConsumerDrainStatus::Idle);
    let discarded = Rc::new(Cell::new(false));
    let mut stream = slot.connect(request, |approved| {
        let (send, peer_receive) = sync_channel::<Vec<u8>>(64);
        let (peer_send, receive) = sync_channel(64);
        let transcript = transcript.to_owned();
        let input_closed = peer_input_closed.clone();
        let peer = thread::spawn(move || {
            let Some(config) = config else {
                let mut received = 0;
                loop {
                    match peer_receive.recv_timeout(Duration::from_secs(2)) {
                        Ok(bytes) => {
                            received += bytes.len();
                            assert!(received <= LIMIT);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(error) => panic!("bounded fixture peer did not retire: {error:?}"),
                    }
                }
                assert_eq!(received != 0, pending_poll_limit == 0);
                return 3;
            };
            serve(MemoryEnd { send: peer_send, receive: peer_receive, pending: VecDeque::new(), deadline, input_closed },
                config, &transcript)
        });
        Ok(Circuit { approved, expected_begin, send: Some(send), receive, pending: VecDeque::new(),
            peer: Some(peer),
            drain_decision: drain_decision.clone(),
            #[cfg(test)]
            stale_drain_seen: stale_drain_seen.clone(),
            peer_joined: peer_joined.clone(),
            connected: false, stream: 0 })
    }).unwrap();
    while stream.poll_open().unwrap().is_pending() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    let authority = match boundary {
        #[cfg(not(test))]
        H2Boundary::WrongPort => Destination::new(HOST, NonZeroU16::new(8443).unwrap()).unwrap(),
        H2Boundary::WrongDnsFamily => default
            .with_exit_address_family(ExitAddressFamily::Ipv6Allowed)
            .unwrap(),
        _ => destination,
    };
    let root = (!matches!(boundary, H2Boundary::WrongDnsFamily))
        .then(|| std::fs::read(ca.join("ca.der")).unwrap());
    let root = root.as_deref();
    let entered_http = Cell::new(false);
    let pack_validated = Cell::new(false);
    let mut pending = run_admitted_tor_h2(
        stream,
        TorH2Policy {
            authority,
            roots: root.as_slice(),
            // Fixed trusted time for the retained disposable certificate.
            trusted_seconds: 1796644800,
            receive_limit: LIMIT,
            send_limit,
            pending_poll_limit,
        },
        || {
            assert_ne!(pending_poll_limit, 0);
            thread::sleep(Duration::from_millis(1));
        },
        |channel| {
            entered_http.set(true);
            let mut session = remote.upload_session(channel, None)?;
            assert_eq!(session.discovery().object_format, format);
            let refs = session.list_refs(None)?;
            let (pack, bytes) = session.fetch(&[tip], have.as_slice(), None, PackCapture(Vec::new()))?;
            assert_eq!(pack.0.len() as u64, bytes);
            assert_eq!(pack.0, fixture_pack(transcript));
            let objects = mrml_git_core::parse_pack_with_format(&pack.0, format).unwrap();
            pack_validated.set(true);
            Ok::<_, mrml_git::HttpsRemoteError>(FetchResult { refs, objects, bytes, discarded: discarded.clone() })
        },
    );
    assert!(pending.poll_complete().unwrap().is_pending());
    assert!(!discarded.get());
    let require_quarantine = || {
        let blocked = slot.connect::<Circuit<'_>>(request, |_| panic!("reused an undrained slot"));
        assert!(matches!(blocked, Err(Error::Unavailable)));
    };
    require_quarantine();

    assert_eq!(entered_http.get(), boundary.fetches());
    #[cfg(not(test))]
    if matches!(decision, DrainDecision::Abandon) {
        drop(pending);
        require_quarantine();
        assert!(peer_joined.get());
        assert!(discarded.get());
        println!("abandoned Git result discarded and slot quarantined");
        return;
    }

    let drain_deadline = Instant::now() + Duration::from_secs(2);
    #[cfg(test)]
    if matches!(decision, DrainDecision::Stale) {
        let prior_isolation = Isolation(NonZeroU64::new(label - 1).unwrap());
        drain_decision.set(Some((DrainDecision::Accept, prior_isolation)));
        while !stale_drain_seen.get() {
            assert!(pending.poll_complete().unwrap().is_pending());
            assert!(Instant::now() < drain_deadline);
            thread::yield_now();
        }
        assert!(!discarded.get());
        require_quarantine();
        drop(pending);
        assert!(peer_joined.get());
        assert!(discarded.get());
        require_quarantine();
        println!("stale owner acknowledgement kept initial metadata unavailable");
        return;
    }
    let successful_fetch = boundary.fetches() && matches!(decision, DrainDecision::Accept);
    if successful_fetch {
        assert!(pack_validated.get());
        assert_eq!(pending.status(), RetirementStatus::Pending);
        assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);
        assert_eq!(slot.drain_status(), ConsumerDrainStatus::Reserved);
    }
    drain_decision.set(Some((decision, isolation)));
    if successful_fetch {
        // Offering the acknowledgement does not poll, join, or release the slot.
        assert!(!peer_joined.get());
        assert_eq!(pending.status(), RetirementStatus::Pending);
        assert_eq!(slot.status(), ConsumerSlotStatus::Reserved);
        assert_eq!(slot.drain_status(), ConsumerDrainStatus::Reserved);
    }
    let completion_result = loop {
        match pending.poll_complete() {
            Ok(Poll::Pending) => {
                assert!(Instant::now() < drain_deadline);
                thread::yield_now();
            }
            completed => break completed,
        }
    };
    assert!(peer_joined.get());
    assert!(matches!(pending.poll_complete(), Err(Error::Cancelled)));
    if matches!(decision, DrainDecision::Refuse) {
        assert!(matches!(completion_result, Err(Error::Transport)));
        require_quarantine();
        assert!(discarded.get());
        println!("owner-refused Git result discarded and slot quarantined");
        if fetch_case.verifies_initial_tree() {
            println!("initial metadata unavailable after owner drain failure");
        }
        return;
    }

    let Poll::Ready(result) = completion_result.unwrap() else {
        unreachable!("the retirement loop returned a pending result");
    };
    assert!(!discarded.get());
    if successful_fetch {
        assert!(peer_input_closed.load(Ordering::Relaxed));
        assert_eq!(pending.status(), RetirementStatus::Delivered);
        assert_eq!(slot.status(), ConsumerSlotStatus::Available);
        assert_eq!(slot.drain_status(), ConsumerDrainStatus::Confirmed);
        println!("in-memory peer observed close; original owner drain confirmed once");
    }
    let available = slot.connect::<Circuit<'_>>(request, |_| Err(Error::Transport));
    assert!(matches!(available, Err(Error::Transport)));
    let result = match (boundary, result) {
        (H2Boundary::Match | H2Boundary::DnsFamilyMatch, Ok(result)) => result,
        (H2Boundary::WrongDnsFamily, Err(TorH2Error::Authority)) => {
            println!("different DNS exit family refused before TLS or HTTP bytes");
            return;
        }
        #[cfg(not(test))]
        (H2Boundary::WrongPort, Err(TorH2Error::Authority)) => {
            println!("different HTTPS port refused before TLS or HTTP bytes");
            return;
        }
        #[cfg(not(test))]
        (H2Boundary::SendLimit, Err(TorH2Error::Tls(TlsError::Io))) => {
            println!("TLS send budget exhausted before admitting any request bytes");
            return;
        }
        #[cfg(not(test))]
        (H2Boundary::PendingLimit, Err(TorH2Error::Tls(TlsError::Io))) => {
            println!("pending-poll budget exhausted before entering HTTP");
            return;
        }
        (_, Err(error)) => panic!("unexpected bounded h2 error: {error:?}"),
        (_, Ok(_)) => panic!("unexpected bounded h2 success"),
    };

    assert_eq!(result.refs.object_format, format);
    assert!(!result.refs.unborn);
    let head = read(transcript, "head.txt");
    assert_eq!(result.refs.default_branch.as_ref().unwrap().as_str().as_bytes(), head.trim_ascii_end());
    ref_inventory_record::assert_matches(
        result.refs.refs.iter().map(|entry| (entry.name.as_str(), entry.id)),
        &read(transcript, "refs.txt"),
    );
    assert!(result.refs.refs.iter().any(|entry| entry.name.as_str().as_bytes() == head.trim_ascii_end() && entry.id == tip));
    verify_stock_objects(transcript, format, &result.objects);
    if fetch_case.verifies_initial_tree() {
        verify_initial_tree(transcript, format, tip, &result.objects);
    }
    if let Some(observe) = observe {
        observe(&result, tip);
    }
    println!("{format}: {} stock objects, {} byte-exact stock pack bytes; result and slot withheld until fixture owner drain",
        result.objects.len(), result.bytes);
}

#[cfg(test)]
fn verify_initial_metadata(
    transcript: &Path,
    format: ObjectFormat,
    tip: ObjectId,
    result: &FetchResult,
    wrong_tree: bool,
    observe: impl FnOnce(&InitialFetchMetadata<'_>),
) {
    use mrml_git::RepositoryError;

    let tree = read(transcript, "tip-tree.txt");
    let tree = ObjectId::parse_for(format, std::str::from_utf8(tree.trim_ascii_end()).unwrap())
        .unwrap();
    assert_ne!(tip, tree);
    let expected = if wrong_tree { tip } else { tree };
    let plan = InitialFetchMetadata::prepare(&result.refs, &result.objects, expected);
    if wrong_tree {
        assert!(matches!(plan, Err(RepositoryError::InvalidReference)));
        println!("drained stock fetch refused an independently mismatched tree");
        return;
    }

    let plan = plan.unwrap();
    assert_eq!(plan.object_format(), format);
    assert_eq!(plan.head(), tip);
    assert_eq!(plan.tree(), tree);
    let head = read(transcript, "head.txt");
    let head = std::str::from_utf8(head.trim_ascii_end()).unwrap();
    assert_eq!(plan.head_record(), format!("ref: {head}\n").as_bytes());
    // The stock fixture advertises exactly one branch, verified above from refs.txt.
    assert_eq!(result.refs.refs.len(), 1);
    assert_eq!(plan.packed_refs(), format!("{tip} {head}\n").as_bytes());
    assert_eq!(
        plan.config(),
        b"[extensions]\n\tobjectformat = sha256\n[core]\n\trepositoryformatversion = 1\n\tbare = false\n",
    );
    let mut stock_objects: Vec<_> = result.objects.iter().collect();
    stock_objects.sort_unstable_by_key(|object| object.id);
    assert_eq!(plan.objects().len(), stock_objects.len());
    assert!(plan.objects().iter().copied().zip(stock_objects).all(|(planned, stock)| {
        std::ptr::eq(planned, stock)
    }));
    println!("owner-retired initial metadata matches stock HEAD, packed refs, tree and objects");
    observe(&plan);
}

#[cfg(test)]
fn readback_parent(transcript: &Path, tls: &Path) -> mrml_runtime::DirectoryCapability {
    let work = transcript.parent().unwrap();
    assert_eq!(tls.parent(), Some(work));
    assert_eq!(transcript.file_name().unwrap(), "initial-transcript");
    assert_eq!(tls.file_name().unwrap(), "tls");
    assert!(work.file_name().unwrap().to_str().unwrap().starts_with("socket-free-git-"));
    let parent = mrml_runtime::DirectoryCapability::open_root(work.to_str().unwrap()).unwrap();
    let identity = parent.metadata().unwrap();
    assert_eq!(Some(identity.uid), mrml_runtime::effective_user_id());
    assert_eq!(identity.mode & 0o7777, 0o700);
    parent
}

#[cfg(test)]
fn verify_retained_readback(
    parent: &mrml_runtime::DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
    result: &FetchResult,
    boundary: H2Boundary,
) {
    use mrml_git::{InitialFetchReadbackError, RemoteRef, verify_initial_fetch_fixture};

    if matches!(boundary, H2Boundary::Match) {
        let mut other_refs = result.refs.clone();
        other_refs.refs.push(RemoteRef {
            name: "refs/heads/other".into(),
            id: plan.head(),
        });
        let other = InitialFetchMetadata::prepare(&other_refs, &result.objects, plan.tree()).unwrap();
        assert!(matches!(
            verify_initial_fetch_fixture(parent, &other),
            Err(InitialFetchReadbackError::InputMismatch)
        ));
        println!("a valid plan with an extra branch was refused before Git staging");
    }

    let evidence = match verify_initial_fetch_fixture(parent, plan) {
        Ok(evidence) => evidence,
        Err(InitialFetchReadbackError::WithdrawalUnconfirmed { .. }) => {
            panic!("Git withdrawal unconfirmed; the private fixture parent is retained");
        }
        Err(_) => panic!("Git did not verify the fixture readback"),
    };
    assert_eq!(result.bytes, 507);
    assert_eq!(evidence.head, plan.head());
    assert_eq!(evidence.tree, plan.tree());
    assert_eq!(usize::from(evidence.object_count), plan.objects().len());
    assert_eq!(evidence.object_count, 6);
    let policy = if matches!(boundary, H2Boundary::Match) {
        "default"
    } else {
        "IPv6-only"
    };
    println!(
        "{policy}: retained readback and withdrawal confirmed for HEAD {}, tree {}, 6 stock SHA-256 objects",
        evidence.head, evidence.tree,
    );
}

fn verify_initial_tree(
    transcript: &Path,
    format: ObjectFormat,
    tip: ObjectId,
    objects: &[mrml_git::PackObject],
) {
    use mrml_git::{Commit, ObjectKind, parse_tree_with_format};

    let lookup = |id| objects.iter().find(|object| object.id == id).unwrap();
    let tip = lookup(tip);
    assert_eq!(tip.kind, ObjectKind::Commit);
    let commit = Commit::parse_with_format(&tip.contents, format).unwrap();
    let expected_tree = read(transcript, "tip-tree.txt");
    assert_eq!(
        commit.tree.to_string().as_bytes(),
        expected_tree.trim_ascii_end()
    );

    let tree = lookup(commit.tree);
    assert_eq!(tree.kind, ObjectKind::Tree);
    let entries = parse_tree_with_format(&tree.contents, format).unwrap();
    let [file] = &entries[..] else {
        panic!("expected the one-file stock tip tree");
    };
    assert_eq!(file.name.as_str(), "fixture.txt");
    assert_eq!(file.mode, 0o100644);
    let blob = lookup(file.id);
    assert_eq!(blob.kind, ObjectKind::Blob);
    assert_eq!(&blob.contents[..], read(transcript, "tip-file.bin"));
    println!(
        "No-have fetch reconstructs stock tip tree {} in memory",
        commit.tree
    );
}

struct PackCapture(Vec<u8>);
impl PackOutput for PackCapture {
    fn write(&mut self, bytes: &[u8]) -> Result<(), HttpsPackError> {
        if self.0.len().checked_add(bytes.len()).is_none_or(|len| len > LIMIT) {
            return Err(HttpsPackError::TooLarge);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(&mut self) -> Result<(), HttpsPackError> { Ok(()) }
}



fn read(directory: &Path, name: &str) -> Vec<u8> {
    let bytes = std::fs::read(directory.join(name)).unwrap();
    assert!(!bytes.is_empty() && bytes.len() < LIMIT);
    bytes
}

fn fixture_pack(transcript: &Path) -> Vec<u8> {
    use mrml_git_core::{PktLineHex, decode_pkt_line_header};

    let wire = read(transcript, "fetch-response.pkt");
    let mut rest = wire.as_slice();
    let mut in_pack = false;
    let mut pack = Vec::new();
    while let Some((header, payload)) = rest.split_first_chunk::<4>() {
        let len = usize::from(decode_pkt_line_header(*header, PktLineHex::Lowercase).unwrap());
        rest = payload;
        if len <= 2 {
            continue;
        }
        let (packet, remaining) = rest.split_at_checked(len.checked_sub(4).unwrap()).unwrap();
        rest = remaining;
        if in_pack {
            match packet.split_first() {
                Some((&1, data)) => pack.extend_from_slice(data),
                Some((&2, _)) => {}
                _ => panic!("unexpected sideband in stock pack fixture"),
            }
        } else {
            in_pack = packet == b"packfile\n";
        }
    }
    assert!(rest.is_empty());
    assert!(pack.starts_with(b"PACK"));
    pack
}


fn verify_stock_objects(transcript: &Path, format: ObjectFormat, objects: &[mrml_git::PackObject]) {
    let expected_objects = read(transcript, "objects.txt");
    let mut expected_ids = std::str::from_utf8(&expected_objects).unwrap().lines().map(str::to_owned).collect::<Vec<_>>();
    expected_ids.sort();
    let mut observed_ids = objects.iter().map(|object| object.id.to_string()).collect::<Vec<_>>();
    observed_ids.sort();
    assert_eq!(observed_ids, expected_ids);

    let profile = match format {
        ObjectFormat::Sha1 => mrml_git_core::ObjectFormat::Sha1,
        ObjectFormat::Sha256 => mrml_git_core::ObjectFormat::Sha256,
    };
    let commit_ids = read(transcript, "commits.txt");
    let expected = std::str::from_utf8(&commit_ids).unwrap().lines().collect::<Vec<_>>();
    assert!(!expected.is_empty());
    assert_eq!(objects.iter().filter(|object| object.kind == mrml_git::ObjectKind::Commit).count(), expected.len());
    for hex in expected {
        let id = ObjectId::parse_for(format, hex).unwrap();
        let commit = objects.iter().find(|object| object.id == id).unwrap();
        assert_eq!(commit.kind, mrml_git::ObjectKind::Commit);
        assert_eq!(&commit.contents[..], read(transcript, &format!("{hex}.commit")));
        let shared_id = mrml_git_core::hash_object(profile, mrml_git_core::ObjectKind::Commit, &commit.contents);
        assert_eq!(shared_id.to_string(), hex);
    }
}

#[cfg(not(test))]
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    match args.as_slice() {
        [transcripts, ca] => {
            run(&transcripts.join("sha256"), ca, ObjectFormat::Sha256, 1, DrainDecision::Accept, FetchCase::Full, H2Boundary::Match);
            run(&transcripts.join("sha1"), ca, ObjectFormat::Sha1, 2, DrainDecision::Accept, FetchCase::Full, H2Boundary::Match);
        }
        [transcript, ca, mode] if mode.as_os_str() == "--incremental" => {
            run(transcript, ca, ObjectFormat::Sha256, 3, DrainDecision::Accept, FetchCase::Incremental, H2Boundary::Match);
        }
        [transcript, ca, mode] if mode.as_os_str() == "--retirement" => {
            for (label, decision) in [(4, DrainDecision::Accept), (5, DrainDecision::Abandon), (6, DrainDecision::Refuse)] {
                run(transcript, ca, ObjectFormat::Sha256, label, decision, FetchCase::Incremental, H2Boundary::Match);
            }
        }
        [transcript, ca, mode] if mode.as_os_str() == "--bounded-h2" => {
            for (label, boundary) in [
                (7, H2Boundary::Match),
                (8, H2Boundary::WrongPort),
                (9, H2Boundary::SendLimit),
                (10, H2Boundary::PendingLimit),
            ] {
                run(transcript, ca, ObjectFormat::Sha256, label, DrainDecision::Accept, FetchCase::Incremental, boundary);
            }
        }
        [transcript, ca, mode] if mode.as_os_str() == "--dns-family" => {
            run(transcript, ca, ObjectFormat::Sha256, 11, DrainDecision::Accept, FetchCase::Incremental, H2Boundary::Match);
            run(transcript, ca, ObjectFormat::Sha256, 12, DrainDecision::Accept, FetchCase::Incremental, H2Boundary::DnsFamilyMatch);
        }
        [transcript, ca, mode] if mode.as_os_str() == "--dns-family-mismatch" => {
            run(transcript, ca, ObjectFormat::Sha256, 13, DrainDecision::Accept, FetchCase::Incremental, H2Boundary::WrongDnsFamily);
        }
        [transcript, ca, mode] if mode.as_os_str() == "--dns-family-initial" => {
            run(transcript, ca, ObjectFormat::Sha256, 14, DrainDecision::Accept, FetchCase::FullWithTree, H2Boundary::Match);
            run(transcript, ca, ObjectFormat::Sha256, 15, DrainDecision::Accept, FetchCase::FullWithTree, H2Boundary::DnsFamilyMatch);
        }
        [transcript, ca, mode] if mode.as_os_str() == "--dns-family-initial-mismatch" => {
            run(transcript, ca, ObjectFormat::Sha256, 16, DrainDecision::Accept, FetchCase::FullWithTree, H2Boundary::WrongDnsFamily);
        }
        _ => panic!("expected transcript directory, fixture TLS directory and optional fixture mode"),
    }
    println!("Tor refused unavailable attempts without a second allocator or socket");
}

#[cfg(test)]
pub(crate) fn run_joined_readback(transcript: &Path, ca: &Path, mode: &str) {
    if mode == "--dns-family-initial-mismatch" {
        run(
            transcript, ca, ObjectFormat::Sha256, 16, DrainDecision::Accept,
            FetchCase::FullWithTree, H2Boundary::WrongDnsFamily,
        );
        return;
    }
    assert_eq!(mode, "--dns-family-initial");
    let parent = readback_parent(transcript, ca);
    for (label, decision, fetch_case, boundary) in [
        (17, DrainDecision::Accept, FetchCase::InitialMetadata, H2Boundary::Match),
        (18, DrainDecision::Accept, FetchCase::InitialMetadata, H2Boundary::DnsFamilyMatch),
        (19, DrainDecision::Stale, FetchCase::InitialMetadata, H2Boundary::Match),
        (20, DrainDecision::Refuse, FetchCase::InitialMetadata, H2Boundary::Match),
        (21, DrainDecision::Accept, FetchCase::InitialMetadataWithWrongTree, H2Boundary::Match),
    ] {
        let expects_readback = matches!(decision, DrainDecision::Accept)
            && matches!(fetch_case, FetchCase::InitialMetadata);
        let calls = Cell::new(0);
        let observe = |result: &FetchResult, tip| {
            verify_initial_metadata(
                transcript,
                ObjectFormat::Sha256,
                tip,
                result,
                matches!(fetch_case, FetchCase::InitialMetadataWithWrongTree),
                |plan| {
                    assert!(expects_readback);
                    calls.set(calls.get() + 1);
                    verify_retained_readback(&parent, plan, result, boundary);
                },
            );
        };
        run_observing_plan(
            transcript, ca, ObjectFormat::Sha256, label, decision, fetch_case, boundary,
            Some(&observe),
        );
        assert_eq!(calls.get(), usize::from(expects_readback));
        if !expects_readback {
            println!("withheld or mismatched result never reached retained readback");
        }
    }
}
