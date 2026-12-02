# Linux two-process IPC baseline

On one Arch WSL2 logical CPU, eight ready 16-byte records in a single Unix sequenced packet sustained 3.36 million verified records/s. Sending the same eight records individually before reading replies sustained 695,159 records/s. The two batched transports had overlapping throughput ranges across three runs. The measured advantage was batching ready work. Moving these small records to shared memory while retaining socket notifications gave no consistent throughput improvement.

## Work and transport

One single-threaded client and one separately executed single-threaded server communicate through a private AF_UNIX SOCK_SEQPACKET socketpair. For each record the client generates an ordered 64-bit sequence and a sequence- and client-dependent 64-bit value. The server verifies both fields and XORs every byte with 0x5a. The client verifies all returned bytes in order. A singleton is sent immediately. In the eight-record cases, all eight inputs exist before timing starts.

- **Socket.** The singleton sends one 16-byte request and reads one reply. The individual burst sends eight packets, then reads eight replies. The batch sends one 128-byte packet and reads one 128-byte reply.
- **Shared.** The processes map a private, size-sealed memfd with eight 16-byte slots per direction. Each direction has one writer and one reader. A blocking one-byte sequenced packet announces one record or one already-ready batch. Each slot publishes its payload using an atomic release store and consumes it using an acquire load. The client consumes all replies before reusing slots. The measurements include the notification syscalls in both directions.
- **Sparse and contended cases.** Sparse clients sleep 1 or 16 ms before each singleton. In contention, two independent client/server pairs share the same logical CPU. Both clients start behind a coordinator barrier and each completes 131,072 records. This exercises CPU competition between pairs. A single server multiplexing clients was outside this run.

## Measurements

Arch Linux on WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, Intel Core i9-13900KF, Oracle 5 rustc `df75c16c9`. All processes inherited affinity to Linux logical CPU 3. Three release suites ran with socket first, shared first, then socket first. Each saturated case processed 131,072 records per client and each sparse case 1,024. Figures are medians of the three run-level statistics. Paired latency entries show clients 0 and 1 separately.

| Workload | Transport | p50 ns | p99 ns | Records/s | CPU ns/record | Switches/s | Switches/record |
|---|---|---:|---:|---:|---:|---:|---:|
| Singleton | Socket | 2270 | 2564 | 430,409 | 2320.6 | 860830.6 | 2.000000 |
| Singleton | Shared | 2334 | 2671 | 418,235 | 2388.7 | 836474.0 | 2.000000 |
| Eight ready, individual | Socket | 10926 | 20172 | 695,159 | 1436.4 | 327133.9 | 0.470589 |
| Eight ready, individual | Shared | 11290 | 20456 | 692,620 | 1441.6 | 320130.7 | 0.458946 |
| Eight ready, batched | Socket | 2320 | 2668 | 3,358,980 | 296.1 | 839719.5 | 0.249992 |
| Eight ready, batched | Shared | 2313 | 2642 | 3,357,618 | 296.1 | 839378.8 | 0.249992 |
| Singleton, 1 ms gap | Socket | 4427 | 18851 | 933 | 11717.1 | 3308.1 | 3.575195 |
| Singleton, 1 ms gap | Shared | 4401 | 19220 | 928 | 11076.2 | 3343.7 | 3.600586 |
| Singleton, 16 ms gap | Socket | 28775 | 53243 | 62 | 43139.6 | 242.7 | 3.916992 |
| Singleton, 16 ms gap | Shared | 25503 | 50605 | 62 | 38399.7 | 241.5 | 3.897461 |
| Two competing pairs | Socket | 5441 / 4677 | 10413 / 10227 | 349,074 | 2862.9 | 698146.2 | 1.999992 |
| Two competing pairs | Shared | 5321 / 5219 | 10280 / 10177 | 350,341 | 2852.1 | 700678.6 | 1.999992 |

Latency brackets submission of the first request through verification of the final reply of one ready group. The eight-record latency is the completion time for the entire group. Sparse RTT starts after the sleep returns. Wall time for throughput includes pacing and starts when the coordinator releases the clients. It ends once every client reports completion, before percentile sorting.

CPU time is the sum of the participants' Linux scheduler-runtime deltas from field one of `/proc/thread-self/schedstat`. Each participant reads its actual voluntary and involuntary switch counters in `/proc/thread-self/status` at the work boundaries. Switches/s divides their summed deltas by coordinator wall time. Switches/record divides by verified records. The sparse counts include switches during the pacing sleeps. Process creation, coordinator CPU, result formatting and sorting are outside the participant counters. The snapshots have small collection overhead and are taken sequentially. [Linux scheduler accounting](https://docs.kernel.org/scheduler/sched-stats.html) and [proc status counters](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html).

In the first socket singleton run the two peers recorded 145,559 voluntary and 116,584 involuntary switches over 131,072 records in 0.310102 s. That is 845,344 switches/s and 1.999992 switches/record. Batched socket throughput ranged from 3,287,959 to 3,427,296 records/s, versus 3,298,113 to 3,457,688 for batched shared memory. The 16 ms sparse p99 ranges were 44,738–63,556 ns and 44,654–63,921 ns respectively. These measurements cover Linux processes under WSL2. Bare-metal Linux, Windows-host switches, VM exits and Gigakernel guest IPC were unmeasured.

## Reproduce

```sh
export MRML_ORACLE5_ROOT=/opt/mrml-oracle-5-df75c16c
export PATH="$MRML_ORACLE5_ROOT/bin:$PATH"
mrml build org.mrml.system.kernel-bench --target linux --release
exe=target/mrml-native/linux/release/mrml-linux-ipc-baseline
taskset -c 3 "$exe"
taskset -c 3 "$exe" reverse
taskset -c 3 "$exe"
```

Each invocation prints per-client latency, per-process runtime in nanoseconds, voluntary/involuntary counts, and the aggregate rates. The fixture uses normal user permissions. Its Linux x86-64 FFI boundary is confined to the comparator binary. Descriptors are fresh and close-on-exec except the explicitly passed peer handles. Both parties check irreversible size seals and length before mapping. The mapping contains only aligned atomic integer words and is unmapped once per owner. The benchmark assumes cooperating peers.
