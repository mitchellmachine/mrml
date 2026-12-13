//! Standalone Linux process comparator for ordered records and rendered frames.
mod inline_analysis;
mod os;
mod render;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    width: usize,  // Ready records per measured round trip.
    packet: usize, // Records per transport request.
    gap_ms: u64,
    lanes: usize,
}
const CASES: &[Case] = &[
    Case::new("singleton", 1, 1, 0, 1),
    Case::new("burst", 8, 1, 0, 1),
    Case::new("batch", 8, 8, 0, 1),
    Case::new("sparse1", 1, 1, 1, 1),
    Case::new("sparse16", 1, 1, 16, 1),
    Case::new("contended", 1, 1, 0, 2),
];
impl Case {
    const fn new(
        name: &'static str,
        width: usize,
        packet: usize,
        gap_ms: u64,
        lanes: usize,
    ) -> Self {
        Self {
            name,
            width,
            packet,
            gap_ms,
            lanes,
        }
    }
    fn records(self) -> usize {
        if self.gap_ms == 0 { 131072 } else { 1024 }
    }
}

#[derive(Default, Clone, Copy)]
struct Counters {
    cpu: u64,
    voluntary: u64,
    involuntary: u64,
}
impl Counters {
    fn sample() -> Self {
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        let get = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        let sched = fs::read_to_string("/proc/thread-self/schedstat").unwrap();
        Self {
            cpu: sched.split_whitespace().next().unwrap().parse().unwrap(),
            voluntary: get("voluntary_ctxt_switches:"),
            involuntary: get("nonvoluntary_ctxt_switches:"),
        }
    }
    fn delta(self, start: Self) -> Self {
        Self {
            cpu: self.cpu - start.cpu,
            voluntary: self.voluntary - start.voluntary,
            involuntary: self.involuntary - start.involuntary,
        }
    }
    fn add(self, other: Self) -> Self {
        Self {
            cpu: self.cpu + other.cpu,
            voluntary: self.voluntary + other.voluntary,
            involuntary: self.involuntary + other.involuntary,
        }
    }
    fn encode(self) -> String {
        format!("{} {} {}", self.cpu, self.voluntary, self.involuntary)
    }
    fn decode(line: &str) -> Self {
        let nums: Vec<u64> = line
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        assert_eq!(nums.len(), 3);
        Self {
            cpu: nums[0],
            voluntary: nums[1],
            involuntary: nums[2],
        }
    }
}

// File performs a single packet read or write. A spare byte detects oversized packets.
fn send(fd: &mut File, bytes: &[u8]) {
    assert_eq!(fd.write(bytes).unwrap(), bytes.len());
}
fn read(fd: &mut File, buf: &mut [u8]) -> usize {
    let n = fd.read(buf).unwrap();
    assert!(n > 0, "unexpected EOF");
    n
}
fn receive(fd: &mut File, bytes: &mut [u8]) {
    let mut buf = [0; 129];
    assert_eq!(read(fd, &mut buf), bytes.len());
    bytes.copy_from_slice(&buf[..bytes.len()]);
}
struct Channel {
    socket: File,
    queue: Option<os::Queue>,
}
impl Channel {
    fn inherited(kind: &str) -> Self {
        let socket = File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
        let queue = (kind == "shm").then(|| {
            os::Queue::map(&File::from(
                io::stdout().as_fd().try_clone_to_owned().unwrap(),
            ))
            .unwrap()
        });
        Channel { socket, queue }
    }
    fn spawn(mut cmd: Command, kind: &str) -> (Child, Self) {
        let (socket, other) = os::packet_pair().unwrap();

        cmd.stdin(other);
        let queue = if kind == "shm" {
            let backing = os::shared_file().unwrap();
            let q = os::Queue::map(&backing).unwrap();
            cmd.stdout(backing);
            Some(q)
        } else {
            cmd.stdout(Stdio::null());
            None
        };
        let worker = cmd.spawn().unwrap();
        drop(cmd);
        (worker, Channel { socket, queue })
    }

    fn send(&mut self, reply: bool, first: usize, data: &[u8]) {
        if let Some(q) = &self.queue {
            for (i, rec) in data.chunks_exact(16).enumerate() {
                q.put(reply, (first + i) as u64, rec);
            }
            send(&mut self.socket, &[(data.len() / 16) as u8]);
        } else {
            send(&mut self.socket, data);
        }
    }
    fn recv(&mut self, reply: bool, first: usize, data: &mut [u8]) {
        if let Some(q) = &self.queue {
            let mut token = [0];
            receive(&mut self.socket, &mut token);
            assert_eq!(token[0] as usize, data.len() / 16);
            for (i, rec) in data.chunks_exact_mut(16).enumerate() {
                q.get(reply, (first + i) as u64, rec);
            }
        } else {
            receive(&mut self.socket, data);
        }
    }
}
fn record(sequence: usize, lane: usize) -> [u8; 16] {
    let n = sequence as u64;
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes[8..].copy_from_slice(&(n.rotate_left(17) ^ (lane as u64 + 1)).to_le_bytes());
    bytes
}
fn child(role: &str, kind: &str, case: Case, lane: usize) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([role, kind, case.name, &lane.to_string()]);
    cmd
}
fn marker(fd: &mut File, expected: u8) {
    let mut v = [0];
    receive(fd, &mut v);
    assert_eq!(v[0], expected);
}
fn server(kind: &str, case: Case, lane: usize) {
    let mut chan = Channel::inherited(kind);
    send(&mut chan.socket, b"R");
    marker(&mut chan.socket, b'G');
    let start = Counters::sample();
    for first in (0..case.records()).step_by(case.packet) {
        let mut buf = [0; 128];
        let data = &mut buf[..16 * case.packet];
        chan.recv(false, first, data);
        for (i, r) in data.chunks_exact_mut(16).enumerate() {
            assert_eq!(r, &record(first + i, lane));
            for b in r {
                *b ^= 0x5a;
            }
        }
        chan.send(true, first, data);
    }
    let used = Counters::sample().delta(start);
    send(&mut chan.socket, used.encode().as_bytes());
}
fn command_byte(expected: u8) {
    let mut b = [0];
    io::stdin().read_exact(&mut b).unwrap();
    assert_eq!(b[0], expected);
}
fn announce(msg: &str) {
    println!("{msg}");
    io::stdout().flush().unwrap();
}
fn client(kind: &str, case: Case, lane: usize) {
    let (mut worker, mut chan) = Channel::spawn(child("server", kind, case, lane), kind);
    marker(&mut chan.socket, b'R');
    let mut samples = Vec::with_capacity(case.records() / case.width);
    announce("ready");
    command_byte(b'G');
    send(&mut chan.socket, b"G");
    let before = Counters::sample();
    let start = Instant::now();
    for base in (0..case.records()).step_by(case.width) {
        let mut want = [0; 128];
        let want = &mut want[..16 * case.width];
        for (i, r) in want.chunks_exact_mut(16).enumerate() {
            r.copy_from_slice(&record(base + i, lane));
        }
        if case.gap_ms != 0 {
            std::thread::sleep(Duration::from_millis(case.gap_ms));
        }
        let sent = Instant::now();
        for (i, part) in want.chunks_exact(16 * case.packet).enumerate() {
            chan.send(false, base + i * case.packet, part);
        }
        for (i, part) in want.chunks_exact_mut(16 * case.packet).enumerate() {
            let mut got = [0; 128];
            let got = &mut got[..part.len()];
            chan.recv(true, base + i * case.packet, got);
            for b in &mut *part {
                *b ^= 0x5a;
            }
            assert_eq!(got, part);
        }
        samples.push(sent.elapsed().as_nanos() as u64);
    }
    let elapsed = start.elapsed().as_nanos();
    let used = Counters::sample().delta(before);
    announce("done");
    command_byte(b'S'); // Keep sorting outside every lane's throughput interval.
    let mut buf = [0; 129];
    let n = read(&mut chan.socket, &mut buf);
    let server = Counters::decode(std::str::from_utf8(&buf[..n]).unwrap());
    assert!(worker.wait().unwrap().success());
    samples.sort_unstable();
    let percentile = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
    println!(
        "{} {} {} {} {}",
        percentile(50usize),
        percentile(99usize),
        elapsed,
        used.encode(),
        server.encode()
    );
}
struct Lane {
    process: Child,
    output: BufReader<ChildStdout>,
}
impl Lane {
    fn line(&mut self) -> String {
        let mut s = String::new();
        assert!(
            self.output.read_line(&mut s).unwrap() > 0,
            "client exited early"
        );
        s.trim().to_owned()
    }
    fn signal(&mut self, v: u8) {
        self.process
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&[v])
            .unwrap();
    }
}
fn run(kind: &str, case: Case) {
    let mut lanes = Vec::new();
    for i in 0..case.lanes {
        let mut process = child("client", kind, case, i)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(process.stdout.take().unwrap());
        lanes.push(Lane { process, output });
    }
    for lane in &mut lanes {
        assert_eq!(lane.line(), "ready");
    }
    let start = Instant::now();
    for lane in &mut lanes {
        lane.signal(b'G');
    }
    for lane in &mut lanes {
        assert_eq!(lane.line(), "done");
    }
    let wall = start.elapsed().as_secs_f64();
    let mut total = Counters::default();
    for (i, lane) in lanes.iter_mut().enumerate() {
        lane.signal(b'S');
        let s = lane.line();
        let cols: Vec<_> = s.split_whitespace().collect();
        assert_eq!(cols.len(), 9);
        let client = Counters::decode(&cols[3..6].join(" "));
        let server = Counters::decode(&cols[6..9].join(" "));
        println!(
            "{kind} {} lane={i} p50_ns={} p99_ns={} lane_ns={} client_cpu_vol_invol={} server_cpu_vol_invol={}",
            case.name,
            cols[0],
            cols[1],
            cols[2],
            client.encode(),
            server.encode()
        );
        total = total.add(client).add(server);
        assert!(lane.process.wait().unwrap().success());
    }
    let records = case.records() * case.lanes;
    let switches = total.voluntary + total.involuntary;
    println!(
        "{kind} {} records={records} wall_s={wall:.6} records_s={:.0} cpu_ns_record={:.1} voluntary={} involuntary={} switches_s={:.1} switches_record={:.6}",
        case.name,
        records as f64 / wall,
        total.cpu as f64 / records as f64,
        total.voluntary,
        total.involuntary,
        switches as f64 / wall,
        switches as f64 / records as f64
    );
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "inline-analysis") {
        if let Err(error) = inline_analysis::command(&args[1..]) {
            eprintln!("inline-analysis: {error}");
            std::process::exit(1);
        }
        return;
    }
    if let [role, kind, width, gap, cpu] = args.as_slice() {
        assert!(matches!(role.as_str(), "render" | "render-server"));
        render::run(
            role,
            kind,
            width.parse().unwrap(),
            gap.parse().unwrap(),
            cpu.parse().unwrap(),
        );
        return;
    }
    if let [role, kind, name, lane] = args.as_slice() {
        assert!(kind == "socket" || kind == "shm");
        let case = *CASES.iter().find(|c| c.name == name).unwrap();
        let lane = lane.parse().unwrap();
        assert!(lane < case.lanes);
        match role.as_str() {
            "server" => server(kind, case, lane),
            "client" => client(kind, case, lane),
            _ => panic!("unknown role"),
        }
    } else {
        assert!(args.is_empty() || args == ["reverse"]);
        let kinds = if args.is_empty() {
            ["socket", "shm"]
        } else {
            ["shm", "socket"]
        };
        for &case in CASES {
            for kind in kinds {
                run(kind, case);
            }
        }
    }
}
