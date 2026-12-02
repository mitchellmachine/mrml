# Eight ready draws at the Graphics queue boundary

The hosted service arm feeds the published Linux scene bytes through the MRML v1 Graphics interface, kernel queue and `CpuRenderProvider::serve`. A single Linux thread calls the consumer and provider sequentially with the real queue page, projection, capability space and private target. This measures the CPU cost of the checked endpoint stages. The two-process Linux socket and shared-memory arms measure process IPC with the same renderer.

## Work and controls

Every arm uses the same `commands(frame)` and independent pixel oracle as the [published renderer study](LINUX_RENDER_IPC.md). All eight draw commands exist when a frame starts. The service fixture validates each 16-byte scene record’s sequence and opaque alpha, maps it to the public typed request and uses `ready::exchange` to encode and validate the ordered replies. The canonical service wire costs 92 bytes per scalar call or 744 per eight-call group, plus 16 or 128 reply bytes. A batched Linux control uses 128-byte payloads in both directions. Scene input, output and pixel work match despite this difference in wire framing.

On each exchange the fixture checks the next queue sequence, dispatches through the bound provider, verifies the completion sequence and operation, consumes the response, and checks every returned area in order. All eight areas differ, so a permuted reply fails validation. The provider checks its exact target write capability before each draw even for a ready group. All arms compare the full 231,840-byte private image (320 × 180 BGRA, eight padding bytes per row) to the independent reference for every one of the 16 scenes and after the last timed frame. The service warm-up releases each exclusive binding for inspection. The entire timed run then uses one binding.

The service timer begins after command generation and any relative pacing sleep, before translating the scene bytes to typed requests. It ends after the final reply has been validated. Total time includes command generation and sparse pacing, with setup and pixel readback outside. Linux peer timings use the published boundaries. Each saturated run contains 8,192 measured frames and each sparse run 512 after 16 warm-ups.

## Renderer change

A preliminary check on CPU 3 measured a 66.8 µs median direct frame and 67.1 µs through the hosted service endpoint. The original rectangle renderer wrote an RGBX pass and revisited the rectangle to set alpha. Each frame covers 117,716 pixels with overdraw. The candidate checks both rectangle endpoints and visible bounds before the first write, encodes the color and opaque alpha once, and fills each selected row of the private image. The existing image constructor bounds its exact backing length and stride. RGBA and BGRA targets retain their channel orders and untouched padding. The scope is the graphics service’s private image implementation. Kernel scanout, queue publication, grant validation and scheduler policy are outside the change.

The 78 timing records come from the signed study at `fd6c9edd71e3967311b1141bb2d9c4c861479302`. The publication checkout carries the same renderer and benchmark source. A separate regression test compares the previous two-pass raster and the row fill across 960 rectangle, format and pitch combinations, including varying destination alpha and protected bytes beyond the image. Both reject partially out-of-bounds rectangles before any write. Graphics v1 defines only opaque replacement and accepts a 24-bit RGB value. A checked endpoint test sends a nonzero reserved high byte and verifies the error reply and untouched target. Alpha blending has no entry point in this interface.

## Measurements

Arch Linux on WSL2, Linux `6.18.58.1-microsoft-standard-WSL2`, Intel Core i9-13900KF, Oracle 5 rustc `df75c16c9`. The hosted service runs on logical CPU 3. The Linux client uses CPU 3, with its peer on CPU 3 or 5. Direct controls run on each renderer CPU. WSL reports those CPUs as cores 1 and 2 of socket 0. Underlying Windows physical placement is unobserved. Trials paired the two release executables for each case in three rounds, alternating which version ran first. Each column reports the median of three run-level values; p99 uses nearest rank. CPU is Linux scheduled participant time in µs per completed frame.

Each cell shows the parent renderer followed by the single-pass renderer. The [78 run records](RENDER_ENDPOINT_FRAMES.csv) preserve individual percentiles, timing windows and counter deltas.

| Arm | Renderer CPU | Width | Gap ms | p99 µs | Frames/s | CPU µs/frame | Linux switches/frame |
|---|---:|---:|---:|---:|---:|---:|---:|
| service | 3 | 8 | 0 | 108.4 → 8.3 | 14433 → 127348 | 68.8 → 7.6 | 0.000 → 0.000 |
| service | 3 | 1 | 0 | 96.7 → 12.8 | 14260 → 114139 | 70.3 → 8.7 | 0.000 → 0.000 |
| direct | 3 | 8 | 0 | 93.1 → 10.4 | 14576 → 136577 | 68.4 → 7.3 | 0.000 → 0.000 |
| socket | 3 | 8 | 0 | 108.9 → 17.1 | 13822 → 96294 | 72.3 → 10.4 | 2.000 → 2.000 |
| shm | 3 | 8 | 0 | 121.0 → 15.3 | 13594 → 98342 | 73.6 → 10.2 | 2.000 → 2.000 |
| direct | 5 | 8 | 0 | 99.1 → 10.9 | 14562 → 135968 | 68.6 → 7.3 | 0.000 → 0.000 |
| socket | 5 | 8 | 0 | 202.3 → 70.3 | 10289 → 29836 | 91.3 → 27.9 | 1.997 → 1.998 |
| shm | 5 | 8 | 0 | 213.4 → 63.9 | 9987 → 30094 | 94.2 → 28.1 | 1.996 → 1.995 |
| service | 3 | 8 | 16 | 143.1 → 73.9 | 61.7 → 61.9 | 111.3 → 55.2 | 1.000 → 1.000 |
| socket | 3 | 8 | 16 | 254.9 → 129.3 | 61.6 → 61.8 | 143.9 → 82.4 | 4.000 → 3.994 |
| shm | 3 | 8 | 16 | 238.7 → 125.1 | 61.6 → 61.8 | 137.6 → 82.7 | 3.984 → 3.996 |
| socket | 5 | 8 | 16 | 349.5 → 229.0 | 61.4 → 61.6 | 187.7 → 131.8 | 3.000 → 3.000 |
| shm | 5 | 8 | 16 | 379.7 → 273.2 | 61.3 → 61.5 | 190.2 → 133.7 | 3.000 → 3.000 |

The saturated, batched service stage increased throughput from 14,433 to 127,348 verified frames/s. Its p99 fell in every pair, from a run range of 96.4–311.5 µs to 8.1–8.9 µs. All 39 pairs used less participant CPU and completed their fixed frame count sooner with the candidate. The shared-CPU sparse shared-memory case lost one p99 pair (201.1 to 220.6 µs). Another parent run in that case had a 2,910.0 µs p99. The sparse median improved, with substantial variation between runs.

The published same-CPU batched controls were 13,475 frames/s, 93.9 µs p99 and 74.1 CPU µs/frame for sockets and 13,416, 101.3 and 74.5 for shared memory. Fresh controls run with the candidate also improve substantially. On split CPUs those batched Linux arms reached 29,836 and 30,094 frames/s. The renderer work is common to both systems. The single-thread service-stage timings cannot establish a transport ranking against two operating processes.

## Counters and live integration

The CSV records the measured Linux voluntary and involuntary context-switch deltas per participating thread from `/proc/thread-self/status`, along with wall time, frame count and runtime from `/proc/thread-self/schedstat`. Divide their summed switch count by elapsed seconds for switches/s or by verified frames for switches/frame. A sparse pacing sleep can contribute switches. For example, in repeat one the saturated same-CPU socket sessions recorded 27,661 and 192,599 actual switches/s before and after, respectively, near two switches/frame in both. The saturated width-eight service runs recorded zero voluntary switches and a total of four involuntary switches before and one after across the three repeats. The service sequence counts completed **logical** request/reply turns. It has no receiver thread to wake. Linux exposed no per-thread wake counter in `/proc/thread-self/sched`, and the scheduler wake tracepoint was unreadable by the benchmark user. Actual Linux wake counts are unavailable. Guest task switches, vCPU wake transitions, VM exits and Windows host switches are unmeasured.

The ordinary Graphics service entry currently calls `serve_once` and exits. Its pre-bound target is 4 × 2 RGBA. The matched guest run requires a supervisor-provided 320 × 180 BGRA target with stride 1,288, a persistent provider for the timed frames, and two separately admitted live peers with complementary endpoint grants. On that route, start the requester’s clock at frame dispatch, stop after validating the ordered last reply, and read back the padded image after timing. Record actual guest task switches, host process switches, runnable transitions and VMM exits in their respective domains. Verify withdrawal of the exact grants and clean retirement of both peers before accepting a result. This study built the service and exercised its hosted endpoint. It did not execute the ordinary two-peer or display path. [Ordinary two-guest acceptance](../gpu/graphics-api/RENDER_QUEUE.md)

## Reproduce

Start from this checkpoint on x86-64 Linux. Create the before arm in a disposable detached worktree. Both arms use the same benchmark and accounting code.

```sh
export MRML_ORACLE5_ROOT=/opt/mrml-oracle-5-df75c16c
export PATH="$MRML_ORACLE5_ROOT/bin:$PATH"
git worktree add --detach ../renderer-before HEAD
git -C ../renderer-before restore --source=98be669f472439bf918d7ee5b078a5fb0d53eec4 -- packages/services/graphics/src/lib.rs
(cd ../renderer-before && mrml build org.mrml.system.kernel-bench --target linux --release)
mrml build org.mrml.system.kernel-bench --target linux --release
exe=target/mrml-native/linux/release/mrml-linux-ipc-baseline
taskset -c 3 "../renderer-before/$exe" render service 8 0 3
taskset -c 3 "$exe" render service 8 0 3
taskset -c 3 "$exe" render socket 8 16 5
taskset -c 3 "$exe" render shm 8 16 5
```

For each repeat (1 to 3), iterate over gap (0 then 16 ms), renderer CPU (3 then 5), and arm (service, direct, socket, shm). Use width 8 for all cases. Append a width-1 case for saturated service. Omit service on CPU 5 and sparse direct. Pin each invocation to CPU 3 except direct, which uses the renderer CPU. Run the candidate first when `repeat + floor(renderer_cpu/2) + width + gap_ms/16` is even, otherwise run the parent renderer first. The candidate and before executables had SHA-256 `71115b3fa2e5143a2d291dd7ffd9913d0276b57ea6126da57a1117737f9a9f93` and `e459dd2a9d74234d7338d7e29fca781bb3a10ca07ae61a80912845ee44514c8a` in the measurement checkout.

```sh
mrml test org.mrml.interface.graphics.render --target linux --release
mrml test org.mrml.service.graphics --target linux --release
mrml test org.mrml.system.kernel-bench --target linux --release
mrml build org.mrml.service.graphics --target native --release
mrml assurance check
```
