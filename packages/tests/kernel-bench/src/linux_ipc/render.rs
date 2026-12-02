//! Hosted frame-ready timings with the graphics service's opaque CPU rectangle renderer.
#[path = "render_service.rs"]
mod service;

use super::{Channel, Counters, marker, read, send};
use mrml_graphics::{Color, ImageMut, Rect, SurfaceFormat};
use std::hint::black_box;
use std::process::Command;
use std::time::{Duration, Instant};

const W: usize = 320;
const H: usize = 180;
const STRIDE: usize = (W + 2) * 4;
const DRAWS: usize = 8;
const WARM: usize = 16;

fn commands(frame: usize) -> [u8; 128] {
    let mut out = [0; 128];
    for (i, rec) in out.chunks_exact_mut(16).enumerate() {
        let phase = frame % 16;
        let (x, y, w, h) = if i == 0 {
            (0, 0, W, H)
        } else {
            (
                (i * 31 + phase * 7) % 144,
                (i * 13 + phase * 3) % 80,
                112 + i,
                70 + i,
            )
        };
        rec[..4].copy_from_slice(&((frame * DRAWS + i) as u32).to_le_bytes());
        for (pos, n) in [x, y, w, h].into_iter().enumerate() {
            rec[4 + 2 * pos..6 + 2 * pos].copy_from_slice(&(n as u16).to_le_bytes());
        }
        rec[12..].copy_from_slice(&[
            (phase * 13 + i * 19) as u8,
            (i * 37) as u8,
            (phase * 17 + i) as u8,
            255,
        ]);
    }
    out
}
fn rect(rec: &[u8]) -> Rect {
    let field = |p: usize| u16::from_le_bytes(rec[p..p + 2].try_into().unwrap()) as u32;
    Rect {
        x: field(4),
        y: field(6),
        width: field(8),
        height: field(10),
    }
}
fn image(bytes: &mut [u8]) -> ImageMut<'_> {
    ImageMut::new(
        bytes,
        W as u32,
        H as u32,
        STRIDE as u32,
        SurfaceFormat::Bgra8Srgb,
    )
    .unwrap()
}
fn draw(target: &mut ImageMut<'_>, first: usize, input: &[u8], results: &mut [u8]) {
    for (offset, (rec, result)) in input
        .chunks_exact(16)
        .zip(results.chunks_exact_mut(16))
        .enumerate()
    {
        assert_eq!(rec[..4], ((first + offset) as u32).to_le_bytes());
        let area = rect(rec);
        target
            .replace_opaque(
                area,
                Color {
                    blue: rec[12],
                    green: rec[13],
                    red: rec[14],
                },
            )
            .unwrap();
        result[..4].copy_from_slice(&rec[..4]);
        result[4..8].copy_from_slice(&(area.width * area.height).to_le_bytes());
    }
}
fn check_results(input: &[u8], results: &[u8]) {
    for (rec, result) in input.chunks_exact(16).zip(results.chunks_exact(16)) {
        assert_eq!(result[..4], rec[..4]);
        let area = rect(rec);
        assert_eq!(result[4..8], (area.width * area.height).to_le_bytes());
        assert_eq!(result[8..], [0; 8]);
    }
}
fn check_pixels(frame: usize, pixels: &[u8]) {
    let mut expected = vec![0x79; STRIDE * H];
    for rec in commands(frame).chunks_exact(16) {
        let r = rect(rec);
        for y in r.y..r.y + r.height {
            let row = y as usize * STRIDE;
            for x in r.x..r.x + r.width {
                let pos = row + x as usize * 4;
                expected[pos..pos + 4].copy_from_slice(&rec[12..]);
            }
        }
    }
    assert_eq!(pixels.len(), expected.len());
    assert!(
        pixels == expected,
        "pixel or stride-padding mismatch in frame {frame}"
    );
}
fn cpu_list() -> String {
    std::fs::read_to_string("/proc/thread-self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
        .unwrap()
        .trim()
        .to_owned()
}
pub(super) fn run(role: &str, kind: &str, width: usize, gap: u64, cpu: u16) {
    if kind == "service" {
        assert_eq!(role, "render");
        assert!(matches!(width, 1 | 8) && matches!(gap, 0 | 16));
        assert_eq!(cpu_list(), cpu.to_string());
        service::run(width, gap, cpu);
        return;
    }
    assert!(matches!(kind, "direct" | "socket" | "shm"));
    assert!(matches!(width, 1 | 8) && matches!(gap, 0 | 16));
    let frames = if gap == 0 { 8192 } else { 512 };
    let mut pixels = vec![0x79; STRIDE * H];
    let server = role == "render-server";
    if server {
        assert_ne!(kind, "direct");
        assert_eq!(cpu_list(), cpu.to_string());
        let mut chan = Channel::inherited(kind);
        send(&mut chan.socket, b"R");
        let mut before = Counters::default();
        for frame in 0..WARM + frames {
            if frame == WARM {
                marker(&mut chan.socket, b'G');
                before = Counters::sample();
            }
            let mut target = image(&mut pixels);
            for i in (0..DRAWS).step_by(width) {
                let first = frame * DRAWS + i;
                let mut req = [0; 128];
                let mut res = [0; 128];
                chan.recv(false, first, &mut req[..16 * width]);
                draw(
                    &mut target,
                    first,
                    &req[..16 * width],
                    &mut res[..16 * width],
                );
                chan.send(true, first, &res[..16 * width]);
            }
            black_box(&pixels);
            if frame < WARM {
                check_pixels(frame, &pixels);
            }
        }
        let used = Counters::sample().delta(before);
        send(&mut chan.socket, used.encode().as_bytes());
        for chunk in pixels.chunks(4096) {
            send(&mut chan.socket, chunk);
        }
        return;
    }
    let client_cpu = cpu_list();
    let mut peer = if kind == "direct" {
        assert_eq!(client_cpu, cpu.to_string());
        None
    } else {
        let mut cmd = Command::new("taskset");
        cmd.args(["-c", &cpu.to_string()])
            .arg(std::env::current_exe().unwrap())
            .args([
                "render-server",
                kind,
                &width.to_string(),
                &gap.to_string(),
                &cpu.to_string(),
            ]);
        let (worker, mut chan) = Channel::spawn(cmd, kind);
        marker(&mut chan.socket, b'R');
        Some((worker, chan))
    };
    let mut samples = Vec::with_capacity(frames);
    let mut before = Counters::default();
    let mut start = Instant::now();
    for frame in 0..WARM + frames {
        if frame == WARM {
            if let Some((_, chan)) = &mut peer {
                send(&mut chan.socket, b"G");
            }
            before = Counters::sample();
            start = Instant::now();
        }
        let req = commands(frame);
        if gap != 0 && frame >= WARM {
            std::thread::sleep(Duration::from_millis(gap));
        }
        let issued = Instant::now();
        let mut target = if peer.is_none() {
            Some(image(&mut pixels))
        } else {
            None
        };
        for (chunk, input) in req.chunks_exact(16 * width).enumerate() {
            let first = frame * DRAWS + chunk * width;
            let mut res = [0; 128];
            let results = &mut res[..input.len()];
            if let Some((_, chan)) = &mut peer {
                chan.send(false, first, input);
                chan.recv(true, first, results);
            } else {
                draw(target.as_mut().unwrap(), first, input, results);
            }
            check_results(input, results);
        }
        if peer.is_none() {
            black_box(&pixels);
        }
        let latency = issued.elapsed().as_nanos() as u64;
        if frame >= WARM {
            samples.push(latency);
        } else if peer.is_none() {
            check_pixels(frame, &pixels);
        }
    }
    let wall = start.elapsed().as_nanos();
    let client = Counters::sample().delta(before);
    let mut renderer = Counters::default();
    if let Some((mut worker, mut chan)) = peer {
        let mut buf = [0; 129];
        let n = read(&mut chan.socket, &mut buf);
        renderer = Counters::decode(std::str::from_utf8(&buf[..n]).unwrap());
        for chunk in pixels.chunks_mut(4096) {
            assert_eq!(read(&mut chan.socket, chunk), chunk.len());
        }
        assert!(worker.wait().unwrap().success());
    }
    check_pixels(WARM + frames - 1, &pixels);
    samples.sort_unstable();
    println!(
        "kind={kind} width={width} gap_ms={gap} client_cpu={client_cpu} render_cpu={cpu} frames={frames} wall_ns={wall} p50_ns={} p99_ns={} client_runtime_ns={} server_runtime_ns={} client_voluntary={} client_involuntary={} server_voluntary={} server_involuntary={}",
        samples[(frames * 50).div_ceil(100) - 1],
        samples[(frames * 99).div_ceil(100) - 1],
        client.cpu,
        renderer.cpu,
        client.voluntary,
        client.involuntary,
        renderer.voluntary,
        renderer.involuntary
    );
}
