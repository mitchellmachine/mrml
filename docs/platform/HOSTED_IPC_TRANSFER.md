# Hosted IPC transfer inlining

The production change adds `#[inline(always)]` to `TaskRuntime::send_ipc_prepared`. The helper returns an authorized message with 4,096 bytes of inline payload capacity. Inlining lets the optimizer see the transfer and its caller together. The measurements cover elapsed time and CPU consumption. They do not count machine-level copies.

## Matched release results

The study compared the kernel in `0a0e99234b1720209ad375d7de06a20981f7c643` (A) with `80f85aa8a5848b1f6a0258ab8b598e7466181a6a` (B). The kernel package in publication parent `66279b4c810e706c78daf37af1605fc1289fcc7d` matches A byte for byte. The annotated kernel package matches B. Both arms used the same benchmark source within each experiment. The tables report those original paired runs. The publication fixtures share the saturated and sparse echo implementation.

Arch WSL2 used Oracle 5 rustc df75c16c9, LLVM 23.1.6 and logical CPU 3 on an i9-13900KF. Runs followed A B B A A B B A. Ranges cover four process invocations per arm. RTT starts before checked delivery and ends after the client's validated reply. Two-client p99 is for the first client. Throughput includes all completed exchanges. Each saturated client completed 524,288 exchanges per case.

| Workload | Parent p99, ns | Inline p99, ns | Parent operations/s | Inline operations/s |
|---|---:|---:|---:|---:|
| Ready receiver, 16-byte enqueue | 518–607 | 272–298 | 1,695,279–1,862,362 | 3,046,136–3,367,909 |
| Blocked receiver, 16-byte RTT | 1,316–1,478 | 676–816 | 735,034–794,730 | 1,482,370–1,576,932 |
| Two clients, 16-byte RTT | 2,897–3,778 | 1,322–1,836 | 703,863–742,489 | 1,512,845–1,643,568 |
| Blocked receiver, 48-byte RTT | 1,314–1,475 | 671–793 | 752,007–794,349 | 1,491,006–1,567,187 |
| Two clients, 48-byte RTT | 2,961–7,348 | 1,378–1,754 | 694,273–750,625 | 1,306,514–1,661,160 |

Linux user plus system CPU time for the four saturated echo cases was 4.150–4.398 seconds on A and 1.952–2.122 seconds on B. The hosted runtime committed one receiver wake for a pair of requests queued before service. Every client progressed, and both builds recorded the same wake and scheduler-decision counts.

For sparse traffic the receiver was blocked before each request. The host thread slept before starting the RTT timer. Each run collected 1,024 checked 16-byte exchanges per gap. **The candidate lost one of four 1 ms pairs**, from 3,746 to 4,536 ns. Sparse throughput includes host sleep and overshoot. The 1 ms groups sustained 923–944 exchanges/s on A and 934–942 on B. Both 16 ms groups sustained about 62/s.

| Pair | 1 ms parent / inline p99, ns | 16 ms parent / inline p99, ns |
|---|---:|---:|
| 1 | 5,670 / 2,502 | 13,231 / 9,190 |
| 2 | 3,746 / 4,536 | 28,726 / 9,610 |
| 3 | 9,325 / 4,966 | 27,150 / 21,958 |
| 4 | 11,356 / 4,129 | 20,856 / 18,687 |

On Windows CPU 3, ready singleton enqueue p99 was 800 ns on A and 300 ns on B in four pairs. Complete ready-case throughput rose from 1.26–1.32 million to 3.06–3.16 million operations/s. In a separate A B B A run, blocked singleton 16-byte RTT p99 was 1,800–2,100 ns on A and 700 ns on B. The Windows benchmark executable grew by 5,120 bytes.

**The normal Oracle 5 UEFI release images of the measured arms were byte-identical**, each 2,148,864 bytes with a 39,231-byte executable section. Both images had SHA-256 `94c44f75efab39faa5346bfd7948387b92c7d1fc2817bc1ef8f59c757bcf6d7f`. All timings are from hosted kernel calls in one process. No guest latency, guest context-switch rate or comparative MINIX result was measured here.

## Reproduce

Use two isolated copies of this publication tree. For A, restore only `packages/system/kernel/src/task_runtime.rs` from the publication parent. B uses the checked-in file. This keeps both benchmark sources identical. The enqueue fixture covers authorized transfer, queue storage, receiver wakes, full-inbox rejection and FIFO delivery. Each RTT fixture checks sender, endpoint, sequence and payload in both directions.

On Arch, select the Oracle 5 toolchain and build each tree through the normal entry point.

```sh
export MRML_ORACLE5_ROOT=/opt/mrml-oracle-5-df75c16c
export PATH="$MRML_ORACLE5_ROOT/bin:$PATH"
export RUST_MIN_STACK=67108864
mrml test org.mrml.system.kernel-bench --target linux --release
```

In each tree's turn, run the following tests in order. Read p99 and elapsed nanoseconds from the fixture. Divide completed operations by elapsed seconds for throughput. Bash time measures CPU over each full process invocation, including validation and sorting.

```sh
for fixture in enqueue_controls blocked_echo_stages sparse_echo_stages; do
    time taskset -c 3 target/mrml-native/linux/release/mrml_kernel_bench_tests \
        --exact "tests::$fixture" --ignored --nocapture
done
```

For Windows, use the windows target and corresponding test executable with the same test arguments. Set RUST_MIN_STACK to 67108864 and inherit logical CPU 3 affinity for the echo fixtures. To compare the default UEFI artifact, run `mrml build org.mrml.system.bootloader --target uefi-x86_64 --release` in both trees, then compare `target/mrml-native/uefi/release/mrml-kernel-pe.efi` and inspect its sections with `objdump -h`.
