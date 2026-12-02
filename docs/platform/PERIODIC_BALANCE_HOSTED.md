# Periodic scheduler balance selection on a hosted CPU

Against signed main `7fe2c2f31518b84748546e2a801ed92372f47063`, end a due scan when the local CPU has fewer than two runnable tasks or the first eligible empty peer wins. For two CPUs, examine the sole remote peer directly. The timestamp and checked deadline still advance before either decision. Eligibility, load ordering and rotating ties keep their original semantics. The selection consumes a borrowed snapshot. Actual task detachment and mailbox admission still perform their existing checks.

## Measurements

Arch on WSL2 `6.18.58.1-microsoft-standard-WSL2`, i9-13900KF, 32 host-reported logical CPUs, benchmark pinned to logical CPU 4. Release Oracle 5 `df75c16c`. The host was shared, with no reservation or frequency lock. Reference executable SHA-256 `f31fe1515b929e3d531c9b943b1da58d1944ca6f3234256f38ce4ae25aa3fcfa`. Candidate `f7b2cf3b6f2d78c88b1f4dd4e7b5137858f0d6abe743dd0890085f9c5e0924aa`.

The table reports medians of eight runs per variant. Raw observations include every run, each timer floor, output checksum and amortized group tails. [Measurement rows](PERIODIC_BALANCE_HOSTED.csv)

| Snapshot CPUs | Workload | Million polls/s, reference → candidate | Single-call p50 ns | Single-call p99 ns | Throughput ratio |
| ---: | --- | ---: | ---: | ---: | ---: |
| 2 | idle | 411.5 → 671.2 | 13 → 12 | 14 → 14 | 1.63× |
| 2 | mostly empty | 412.1 → 556.3 | 14 → 13 | 15 → 14 | 1.35× |
| 2 | mixed | 411.1 → 580.0 | 14 → 13 | 15 → 14 | 1.41× |
| 2 | all busy | 405.2 → 585.5 | 14 → 13 | 15 → 14 | 1.45× |
| 2 | not due | 765.2 → 775.4 | 12 → 12 | 13 → 13 | 1.01× |
| 8 | idle | 164.4 → 913.9 | 17 → 12 | 18 → 13 | 5.56× |
| 8 | mostly empty | 96.5 → 392.1 | 22 → 14 | 23 → 15 | 4.07× |
| 8 | mixed | 97.4 → 104.5 | 22 → 21 | 23 → 22 | 1.07× |
| 8 | all busy | 96.1 → 108.4 | 22 → 21 | 23 → 23 | 1.13× |
| 8 | not due | 754.4 → 727.9 | 12 → 12 | 13 → 13 | 0.96× |
| 256 | idle | 7.3 → 891.5 | 145 → 12 | 147 → 13 | 121.62× |
| 256 | mostly empty | 3.1 → 378.2 | 327 → 14 | 334 → 15 | 120.11× |
| 256 | mixed | 3.1 → 156.2 | 327 → 17 | 345 → 26 | 49.76× |
| 256 | all busy | 3.1 → 3.3 | 326 → 283 | 336 → 293.5 | 1.06× |
| 256 | not due | 692.8 → 763.0 | 12 → 12 | 13 → 13 | 1.10× |

Each snapshot has capacity eight per CPU. Local idle has zero local runnable tasks and one runnable per remote. Mostly empty has four local runnable tasks and empty remotes. Mixed has four local, one runnable on other CPUs except every fourth remote is empty. All busy has four local and one runnable per remote. Not due uses the same occupied snapshot with the deadline beyond the measurement window. Two-CPU mixed and all-busy are independent repeats of the same state. At eight CPUs mixed has one empty destination, so rotation often has to scan back to it.

For 256 snapshots, the mixed case improved in all eight adjacent pairs (26.62× to 52.01×). For two occupied CPUs, seven of eight pairs improved (0.75× to 1.57×). The 8-CPU not-due control lost 4% median throughput with identical single-call p50/p99. The typical empty clock interval was 12/13 ns p50/p99. The candidate's final run measured 15/18 ns. Small single-call differences are close to this floor.

The candidate runs at the existing timer cadence and only shortens work inside a due selection. The idle row measures CPU work conditional on an existing due evaluation. System idle watts, host switches, vCPU wakes, guest task switches and VM exits were unmeasured. For scale, if **one** CPU executes 1,000 due polls/s on the 256-entry mostly-empty snapshot, the difference between median grouped p50 costs (314.398 vs 2.625 ns/poll) corresponds to about 0.031% of that CPU. This is a conditional estimate. Actual guest cadence and workload mix determine the benefit.

The regression test checks 36 two-CPU and 216 three-CPU layouts across every local CPU and 12 ticks per layout/local pair, including full, zero-capacity and blocked-occupied peers, rotation and off-deadline calls. An idle overflow test checks the error at the last representable tick. The benchmark separately checks selection against an independent sorted rank/rotation oracle and a whole-run selection checksum. The final hosted kernel suites passed 830 tests on Arch and 829 on Windows. The production change is confined to `PeriodicBalancer::poll`.

For an independent reproduction, require exact agreement on every destination/load/error, a gain in at least 7/8 paired mixed-256 and empty-8 runs, and at most 10% median throughput loss on each all-busy and not-due control. These are repeat-run criteria, not a fleet performance gate. For a live claim, require matched steady-state samples and positive cycle or wall-time savings beyond the cost of sampling, at equal migration/wake counts and fairness.

## Where to measure next

| Priority | Source and hypothesis | Cost and discriminating experiment |
| --- | --- | --- |
| 1. Periodic CPU selection | `scheduler.rs::PeriodicBalancer::poll` revisits remote snapshots even when its answer is already determined. The existing hosted benchmark has 256 snapshots and the signed SMP probe uses two. | Small policy-only change with an exact reference ordering. Measure actual frequency before projecting savings to a service. The experiment below isolates this operation. |
| 2. Service restart and resident memory | The KVM and WHP `reprovision_isolated_service_at` paths clear an image before `PeImage::materialize_at` clears it again. KVM reaches it through `load_verified_executable` and `load_pe`. `AccountedTaskRuntime::required_pages` separately charges fixed task domains and inline inboxes. | Low measurement cost, moderate change risk. Time verified image materialization across actual image sizes, count bytes cleared, and distinguish cold startup, restart and resident committed pages. Before merging any change, compare abandoned/error-image contents, stack clearing and publication order at every failure point. Saving a write pass does not release a page. [Firecracker, NSDI 2020](https://www.usenix.org/conference/nsdi20/presentation/agache) |
| 3. IPC copy and wake notification | In `component_queue.rs`, publication and response clear the entire data area, then overwrite the occupied prefix. Consumption clears it again. `task_runtime.rs::timer_tick_and_expire_receives` separately constructs the due set and prepares each wake. | Low cost to vary payload size and deadline density independently. First compare a single fully initializing copy-plus-tail-clear with original bytes on both sides, including after a longer prior payload. Count logical publishes, actual wakes and blocked-peer latency separately. An event-suppression experiment needs a race-free arm/recheck and pressure tests before changing wake behavior. Preserve idle blocking, exact token, capability checks and release/acquire publication. [seL4 IPC](https://docs.sel4.systems/Tutorials/ipc.html) and [Virtio 1.2, sections 2.7.7 and 2.7.10](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) |
| 4. Software page-table construction and verification | `arch/x86_64/service_space.rs::build_page_tables` maps each range. In `arch/x86_64/page_table.rs`, `map` descends for each 4 KiB leaf and `verify_mapped` walks each leaf independently. `prepare_fresh_boot_private_paths` already advances by leaf-table spans. | Moderate implementation cost. Use a counting `PageTableStore` with 1, 512 and 513 leaves, including an unaligned start, injected errors, and mixed permissions. Test reuse only inside an exclusively owned inactive range. Compare every leaf, error, charge and rollback outcome. Hardware TLB misses require separate measurements. [Linux kernel page-table operations](https://docs.kernel.org/mm/process_addrs.html) |

Linux's scheduler documentation locates periodic balancing work separately from ordinary dispatch. Lozi and colleagues show why checking actual placement and idle CPUs matters. Here the reference preserves every eligibility decision, the winning load, and rotation among tied peers. [Linux scheduler domains](https://docs.kernel.org/scheduler/sched-domains.html) and [Lozi et al., EuroSys 2016](https://doi.org/10.1145/2901318.2901326)

## Reproduction and guest boundary

Use two disposable worktrees at the parent revision and the candidate. Copy the candidate's `packages/tests/kernel-bench/src/{balance_scan.rs,lib.rs}` to the reference. Build both using the same installed Oracle 5 toolchain and compiled MRML frontend. All measured host processes use one pinned WSL logical CPU. The 256 entries are scheduler snapshots on that one CPU.

```text
mrml test org.mrml.system.kernel-bench --target linux --release
taskset -c 4 target/mrml-native/linux/release/mrml_kernel_bench_tests --ignored --exact balance_scan::balance_scan --nocapture --test-threads=1
mrml test org.mrml.system.kernel --target linux
mrml test org.mrml.system.kernel --target windows
```

Run the binaries in reference/candidate/candidate/reference then candidate/reference/reference/candidate order, repeating the full sequence twice. Per case, after an untimed ordering check and 128 warmup groups, time 2,048 groups of 64 polls. Then time 16,384 individual calls, recording the result before stopping the clock and checking the identity outside the timed region. Each invocation also measures 16,384 empty clock intervals. Group p50/p99 are nearest-rank elapsed group time divided by 64. Single-call p50/p99 include the clock floor. Throughput divides counted polls by total group time. Absolute latencies near the floor have limited resolution. Setup, logging, sleeping, migration, timer delivery, IPC and snapshot collection are outside this measurement.

The two-vCPU non-production guest integration path is `packages/tools/vmm/whp-run/src/main.rs` mode `smp-periodic-balance-probe`, with a matching signed diagnostic kernel package, package public root, kernel public root and minimum version. The bootloader gates this path on `smp-ipi-probe` and `smp-periodic-balance-probe`. `whp-smp-periodic-balance-probe` supplies the WHP startup handshake. `publish_periodic_balance_tick` calls `timer_tick_and_publish → poll_and_publish → PeriodicBalancer::poll`. The remote CPU starts with one task. Two published migrations from a source starting with five tasks must end at 3/3 with bootstrap port 0x4d64 reporting 2 and application port 0x4d63 reporting 0x00010002. This topology exercises the sole-peer choice. The larger empty-peer shortcut requires a different topology. The probe's runner times include boot and terminal exits. Historical signed guest observations are documented in the [dated engineering ledger](https://github.com/mitchellmachine/mrml/blob/0d898ca0cb8efe215c23413d6928ed85232e6531/docs/GIGAKERNEL.md#L3072-L3085). Current live attribution would need candidate and reference signed diagnostic packages and many matched balance rounds timed after boot. This experiment ran hosted code only. It required no peer joint registration, KVM device access, strict boot, or physical hardware.
