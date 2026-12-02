# Frame-ready latency through the MRML CPU renderer

This hosted fixture measures how much two Linux process transports add to a frame of actual MRML drawing. The direct control executes the same command decoder, graphics calls and result checks on the renderer’s assigned logical CPU. The socket and shared-memory arms run the renderer in a separate, single-threaded Linux process. Both reuse the [Linux IPC baseline](LINUX_IPC_BASELINE.md) transport implementation.

## Frame and timing

Each frame starts with eight ready 16-byte draw commands. One covers a 320 × 180 BGRA8 sRGB surface, then seven overlapping rectangles vary in location and color over 16 scenes. All arms execute eight calls to `mrml_graphics::ImageMut::replace_opaque` and cover 117,716 pixels counting overdraw. Rows have eight padding bytes. The client verifies the sequence and rectangle area of every reply. The renderer's full 231,840-byte backing buffer, including padding, is checked against an independent pixel writer for every scene during warm-up. After the final timed frame the remote renderer sends its full buffer to the client for another byte-for-byte check. In the direct arm the client checks that same buffer locally.

Width 1 performs eight synchronous draw/reply exchanges per frame. Width 8 sends all eight ready commands and receives eight ordered results in one exchange. Socket uses Unix `SOCK_SEQPACKET`. Shared memory uses the existing size-sealed memfd with eight slots per direction and a blocking socket notification each way. Only commands and replies cross the timed transport. There is no wait to fill a batch.

Frame-ready latency starts after command generation and any pacing sleep, immediately before dispatch. It ends after the client verifies the last reply. Throughput uses the full measured loop, including command generation and pacing. CPU is the sum of client and renderer scheduler runtime from field one of Linux `/proc/thread-self/schedstat`, counted once for direct rendering. Snapshots have small sequential-read overhead. Process startup, final readback, sorting and reporting are outside these totals. The renderer checks its warm-up image after sending the last reply, so the final warm-up check can overlap the start of the first timed client frame. Renderer CPU accounting starts after that check. The 16 ms sparse case sleeps before each frame. Its throughput includes this relative sleep and can vary with host scheduling.

## Results

Arch Linux under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, Intel Core i9-13900KF, Oracle 5 release compiler `df75c16c9`. Process affinity uses Linux logical CPU numbers. The IPC client ran on CPU 3 and the renderer ran on CPU 3 or 5. Each direct control ran on the corresponding renderer CPU. WSL2 reported CPU 3 on core 1 and CPU 5 on core 2 of socket 0. Windows scheduling of those virtual CPUs was outside the fixture.

Three runs rotated execution order across direct, socket and shared memory. Each arm rendered 16 warm-up scenes followed by 8,192 saturated frames or 512 sparse frames. Figures below are medians of three run-level statistics. p99 uses nearest rank on whole-frame latency. FPS means verified frames per second, and CPU means microseconds of scheduled participant time per frame.

| Renderer CPU | Draws/exchange | Gap ms | Arm | p99 µs (range) | Frames/s | CPU µs/frame | Δ CPU µs/frame |
|---:|---:|---:|---|---:|---:|---:|---:|
| 3 | 1 | 0 | direct | 89.9 (81.3–104.0) | 14049 | 71.0 | — |
| 3 | 1 | 0 | socket | 116.5 (104.7–164.1) | 10798 | 92.5 | 21.7 |
| 3 | 1 | 0 | shm | 119.3 (107.7–171.2) | 10757 | 93.0 | 22.0 |
| 3 | 8 | 0 | direct | 87.4 (81.0–104.1) | 14075 | 71.3 | — |
| 3 | 8 | 0 | socket | 93.9 (85.9–112.3) | 13475 | 74.1 | 3.4 |
| 3 | 8 | 0 | shm | 101.3 (87.0–133.5) | 13416 | 74.5 | 3.5 |
| 3 | 8 | 16 | direct | 130.8 (120.3–139.5) | 61.7 | 98.6 | — |
| 3 | 8 | 16 | socket | 188.0 (184.9–211.1) | 61.6 | 131.1 | 32.5 |
| 3 | 8 | 16 | shm | 190.4 (165.3–202.0) | 61.6 | 131.6 | 33.0 |
| 5 | 1 | 0 | direct | 85.0 (84.0–116.4) | 14075 | 71.2 | — |
| 5 | 1 | 0 | socket | 406.6 (368.2–428.2) | 3718 | 227.0 | 155.8 |
| 5 | 1 | 0 | shm | 420.0 (400.8–429.6) | 3699 | 228.6 | 157.4 |
| 5 | 8 | 0 | direct | 81.9 (80.6–122.0) | 14108 | 71.1 | — |
| 5 | 8 | 0 | socket | 150.2 (138.4–157.4) | 10322 | 91.6 | 20.6 |
| 5 | 8 | 0 | shm | 141.0 (125.4–159.3) | 10351 | 91.4 | 20.3 |
| 5 | 8 | 16 | direct | 144.6 (113.4–182.4) | 61.7 | 109.7 | — |
| 5 | 8 | 16 | socket | 319.2 (289.7–341.1) | 61.4 | 159.4 | 62.7 |
| 5 | 8 | 16 | shm | 264.1 (255.6–351.6) | 61.4 | 157.1 | 60.4 |

Δ CPU is the median of each arm’s per-repeat difference from its matched direct control. The p99 range gives the lowest and highest run-level p99. The [54 individual run records](LINUX_RENDER_IPC.csv) include p50 and the separate CPU totals. The measured release executable had SHA-256 `afa642f4060f5e0bfd892740d0726f995a9d295abbdf3aa6694775341c5e83f1`.

With both peers on CPU 3, batching eight ready draws reduced the median paired excess wall time over direct rendering from 21.4 to 3.2 µs/frame for sockets and from 22.0 to 3.5 µs/frame for shared memory. With the renderer on CPU 5, those costs rose to 197.9 and 199.3 µs/frame for individual exchanges and 26.0 and 25.7 µs/frame for batches. These differences include the request/reply protocol and scheduling. Moving the records to shared memory retained both blocking notifications. The ranges across repeats do not establish a consistent tail-latency advantage for either batched transport.

Sparse pacing held throughput close to 61–62 frames/s in every arm, while split-CPU p99 rose to 319.2 µs for sockets and 264.1 µs for shared memory. Direct rendering on CPU 5 had a sparse p99 of 144.6 µs. The benchmark does not attribute that extra latency to individual syscalls, cache transfers or host scheduling events.

## Reproduce

Use the normal MRML frontend from the repository root in x86-64 Linux with the reviewed Oracle 5 toolchain and util-linux `taskset`. Example commands for a batched sparse frame on split logical CPUs:

```sh
export MRML_ORACLE5_ROOT=/opt/mrml-oracle-5-df75c16c
export PATH="$MRML_ORACLE5_ROOT/bin:$PATH"
mrml build org.mrml.system.kernel-bench --target linux --release
exe=target/mrml-native/linux/release/mrml-linux-ipc-baseline
taskset -c 5 "$exe" render direct 8 16 5
taskset -c 3 "$exe" render socket 8 16 5
taskset -c 3 "$exe" render shm    8 16 5
```

The three numeric arguments are draws per exchange, pacing gap in milliseconds and renderer logical CPU. For each renderer CPU (3 then 5), run (1, 0), (8, 0), (8, 16). Pin the direct invocation to the chosen renderer CPU and both IPC client invocations to 3. Rotate arm order for the three repeats: direct/socket/shm, socket/shm/direct, shm/direct/socket. Every successful invocation prints the placement, frame count, elapsed nanoseconds, p50/p99 and participant CPU times. This measurement covers cooperating Linux processes and an in-memory framebuffer. Service authorization, MicroVM delivery, GPU presentation, scanout, end-to-end display latency and native Linux performance were unmeasured.
