//! Single-thread hosted timing of the actual CPU queue endpoint. No VMM,
//! host thread handoff, pacing, or display presentation takes place here.
use super::*;
use core::hint::black_box;
extern crate std;
use std::{time::Instant, vec::Vec};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Direct,
    Scalar,
    Ready,
}

fn sample(mode: Mode, width: usize, repeat: usize) -> [u8; 40] {
    const SAMPLES: usize = 4096;
    let f = Fixture::new(1150);
    let mut pixels = [7; 40];
    let mut direct_pixels = pixels;
    let mut direct = ImageMut::new(&mut direct_pixels, 4, 2, 20, SurfaceFormat::Bgra8Srgb).unwrap();
    let mut page = [0; PAGE_SIZE as usize];
    let (mut consumer, mut server) = f.bind(&mut pixels, f.write).unwrap();
    consumer
        .initialize(&mut page, &f.projection, &f.caps)
        .unwrap();
    let mut timings = Vec::with_capacity(SAMPLES);
    let mut last_completed = 0;
    let mut warmup_completed = 0;
    for index in 0..(256 + SAMPLES) {
        let mut calls = [request(); wire::ready::MAX_CALLS];
        for (i, call) in calls[..width].iter_mut().enumerate() {
            call.rgb = ((index * 31 + i) & 0xff_ffff) as u32;
            call.x = (i % 3) as u32;
        }
        let work = black_box(&calls[..width]);
        let start = Instant::now();
        match mode {
            Mode::Direct => {
                for call in work {
                    assert_eq!(direct.apply_opaque(*call), Ok(4));
                }
                black_box(&direct);
            }
            Mode::Scalar | Mode::Ready => {
                let step = if mode == Mode::Scalar { 1 } else { width };
                for chunk in work.chunks(step) {
                    let mut results = [Ok(0); wire::ready::MAX_CALLS];
                    wire::ready::exchange(chunk, &mut results[..chunk.len()], |request, reply| {
                        let note = if mode == Mode::Scalar {
                            consumer.submit(
                                &mut page,
                                &f.projection,
                                &f.caps,
                                wire::OP_REPLACE_OPAQUE,
                                request,
                            )
                        } else {
                            let records = wire::ready::records(request)?;
                            let header =
                                &request[..request.len() - records.len() * wire::REQUEST_BYTES];
                            consumer.submit_ready(
                                &mut page,
                                &f.projection,
                                &f.caps,
                                wire::OP_REPLACE_OPAQUE,
                                header,
                                records,
                            )
                        }
                        .unwrap();
                        let done = server
                            .serve(&mut page, &f.projection, &f.caps, note)
                            .unwrap();
                        let (_, bytes) = consumer
                            .consume_response(&mut page, &f.projection, &f.caps, done, reply)
                            .unwrap();
                        last_completed = done.sequence();
                        Some(bytes)
                    })
                    .unwrap();
                    assert!(results[..chunk.len()].iter().all(|result| *result == Ok(4)));
                }
                black_box(&server);
            }
        }
        let elapsed = start.elapsed().as_nanos() as u64;
        if index >= 256 {
            timings.push(elapsed);
        } else {
            warmup_completed = last_completed;
        }
    }
    let logical = last_completed - warmup_completed;
    let ns: u64 = timings.iter().sum();
    timings.sort_unstable();
    let q = |percent: usize| timings[(SAMPLES * percent).div_ceil(100) - 1];
    std::println!(
        "READY_TIMING,{repeat},{width},{mode:?},{SAMPLES},{logical},{ns},{},{},{}",
        q(50),
        q(95),
        q(99)
    );
    if mode == Mode::Direct {
        direct_pixels
    } else {
        pixels
    }
}

#[test]
#[ignore = "opt-in single-thread hosted timing, no microVM"]
fn direct_scalar_ready() {
    let modes = [Mode::Direct, Mode::Scalar, Mode::Ready];
    for repeat in 0..6 {
        for width in [1, wire::ready::MAX_CALLS] {
            let mut reference = None;
            for i in 0..3 {
                let pixels = sample(modes[(repeat + i) % 3], width, repeat);
                if let Some(expected) = reference {
                    assert_eq!(pixels, expected);
                }
                reference = Some(pixels);
            }
        }
    }
}
