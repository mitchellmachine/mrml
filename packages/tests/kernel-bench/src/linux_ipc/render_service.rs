//! Single-thread stage control through the kernel queue and the Graphics provider.
use super::{Counters, DRAWS, H, STRIDE, W, WARM, check_pixels, commands, rect};
use mrml_graphics::render_queue::{BindingGenerations, CpuRenderProvider, RenderTarget};
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::{
    CapabilitySpace, GraphicsBufferDescriptor, GraphicsFormat, MemoryPoolTable,
    MicrovmInterfaceQueueConsumer, MicrovmPeerPageProjection, ObjectId, PAGE_SIZE, PhysicalExtent,
    Rights, reserve_microvm_peer_page_projection,
};
use std::time::{Duration, Instant};

struct Endpoint<'a> {
    provider: CpuRenderProvider<'a>,
    consumer: MicrovmInterfaceQueueConsumer,
    caps: CapabilitySpace<12>,
    projection: MicrovmPeerPageProjection,
    _memory: MemoryPoolTable<1, 1, 2>,
    page: [u8; PAGE_SIZE as usize],
    sequence: u64,
}

impl<'a> Endpoint<'a> {
    fn bind(pixels: &'a mut [u8]) -> Self {
        let mut caps = CapabilitySpace::new();
        let mut memory = MemoryPoolTable::new(1151).unwrap();
        let (pool, allocation) = memory
            .create_root(
                1,
                2,
                0,
                Rights::ALLOCATE
                    .union(Rights::CONTROL)
                    .union(Rights::INSPECT),
                &mut caps,
            )
            .unwrap();
        let rights = Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL);
        let peers = [100, 101].map(|id| caps.insert(ObjectId(id), rights).unwrap());
        let (projection, _) = reserve_microvm_peer_page_projection(
            &mut memory,
            pool,
            allocation,
            peers[0],
            peers[1],
            0x700,
            0x800,
            &mut caps,
        )
        .unwrap();
        let object = ObjectId(103);
        let descriptor = GraphicsBufferDescriptor::new(
            object,
            1,
            PhysicalExtent::new(W as u32, H as u32).unwrap(),
            STRIDE as u32,
            pixels.len() as u64,
            GraphicsFormat::Bgra8Srgb,
        )
        .unwrap();
        let write = caps.insert(object, Rights::WRITE).unwrap();
        let (mut consumer, provider) = CpuRenderProvider::bind(
            RenderTarget {
                descriptor,
                private_bytes: pixels,
                write,
            },
            BindingGenerations {
                provider: 2,
                system: 3,
                policy: 4,
                binding: 5,
            },
            &projection,
            peers,
            &caps,
        )
        .unwrap();
        let mut page = [0; PAGE_SIZE as usize];
        consumer.initialize(&mut page, &projection, &caps).unwrap();
        Self {
            provider,
            consumer,
            caps,
            projection,
            _memory: memory,
            page,
            sequence: 0,
        }
    }

    fn exchange(&mut self, request: &[u8], reply: &mut [u8]) -> Option<usize> {
        let records = wire::ready::records(request)?;
        let note = if records.len() == 1 {
            self.consumer.submit(
                &mut self.page,
                &self.projection,
                &self.caps,
                wire::OP_REPLACE_OPAQUE,
                request,
            )
        } else {
            let header = &request[..request.len() - records.len() * wire::REQUEST_BYTES];
            self.consumer.submit_ready(
                &mut self.page,
                &self.projection,
                &self.caps,
                wire::OP_REPLACE_OPAQUE,
                header,
                records,
            )
        }
        .unwrap();
        let next = self.sequence + 1;
        assert_eq!(note.sequence(), next);
        let done = self
            .provider
            .serve(&mut self.page, &self.projection, &self.caps, note)
            .unwrap();
        assert_eq!(done.sequence(), next);
        let (op, bytes) = self
            .consumer
            .consume_response(&mut self.page, &self.projection, &self.caps, done, reply)
            .unwrap();
        assert_eq!(op, wire::OP_REPLACE_OPAQUE);
        self.sequence = next;
        Some(bytes)
    }

    fn frame(&mut self, scene: &[u8; DRAWS * 16], frame: usize, width: usize) {
        let records = scene.as_chunks::<16>().0;
        let calls: [wire::ReplaceOpaqueRequest; DRAWS] = std::array::from_fn(|i| {
            let rec = &records[i];
            assert_eq!(rec[..4], ((frame * DRAWS + i) as u32).to_le_bytes());
            assert_eq!(rec[15], 255);
            let r = rect(rec);
            wire::ReplaceOpaqueRequest {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
                rgb: u32::from_le_bytes([rec[12], rec[13], rec[14], 0]),
            }
        });
        for group in calls.chunks(width) {
            let mut results = [Ok(0); DRAWS];
            wire::ready::exchange(group, &mut results[..group.len()], |request, reply| {
                self.exchange(request, reply)
            })
            .unwrap();
            for (call, result) in group.iter().zip(results) {
                assert_eq!(result, Ok(u64::from(call.width) * u64::from(call.height)));
            }
        }
    }
}

pub(super) fn run(width: usize, gap: u64, cpu: u16) {
    let mut pixels = vec![0x79; STRIDE * H];
    // Release the exclusive binding before independently inspecting its private backing.
    for frame in 0..WARM {
        Endpoint::bind(&mut pixels).frame(&commands(frame), frame, width);
        check_pixels(frame, &pixels);
    }
    let frames: usize = if gap == 0 { 8192 } else { 512 };
    let mut samples = Vec::with_capacity(frames);
    let mut ep = Endpoint::bind(&mut pixels);
    let before = Counters::sample();
    let start = Instant::now();
    for frame in WARM..WARM + frames {
        let scene = commands(frame);
        if gap > 0 {
            std::thread::sleep(Duration::from_millis(gap));
        }
        let issued = Instant::now();
        ep.frame(&scene, frame, width);
        samples.push(issued.elapsed().as_nanos() as u64);
    }
    let wall = start.elapsed().as_nanos();
    let used = Counters::sample().delta(before);
    let completions = ep.sequence;
    assert_eq!(completions as usize, frames * (DRAWS / width));
    drop(ep);
    check_pixels(WARM + frames - 1, &pixels);
    samples.sort_unstable();
    println!(
        "kind=service width={width} gap_ms={gap} cpu={cpu} frames={frames} wall_ns={wall} p50_ns={} p99_ns={} runtime_ns={} voluntary={} involuntary={} completions={completions}",
        samples[(frames * 50).div_ceil(100) - 1],
        samples[(frames * 99).div_ceil(100) - 1],
        used.cpu,
        used.voluntary,
        used.involuntary
    );
}
