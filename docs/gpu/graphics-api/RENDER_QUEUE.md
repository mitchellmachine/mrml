# One CPU render request over a projected queue

**PARTIALLY IMPLEMENTED.** A client can encode one opaque rectangle for an image chosen at binding time. The graphics endpoint consumes the request using MRML's existing capability-checked peer queue and calls the CPU renderer. The initial reference test runs both endpoints in a host process. A [signed two-guest test](GUEST_HANDOFF.md) now executes the client and provider separately under nested KVM. Ordinary cross-guest service admission and presentation remain **PLANNED**.

## The call and its authority

1. Trusted setup supplies an authoritative image descriptor, matching exclusively borrowed backing, and a live capability carrying exactly WRITE on that object. It supplies both address-space capabilities and the exact peer-page projection. The binding fixes the interface fingerprint and the interface, provider, system, policy and binding generations. Changing the backing or retiring a generation requires retiring this endpoint first.
2. The client encodes `replace_opaque(x, y, width, height, rgb)`. The 92-byte record has a 72-byte generation-1 MRML call header and five little-endian 32-bit fields. Positive extents, nonoverflowing edges and a color in 0x00RRGGBB are required. The route selects the image. The record carries no host pointer, image selector, capability transfer, output, display configuration or present operation.
3. On delivery the provider verifies the existing queue notification against the exact projection, sequence, operation and live peer capabilities. It copies the bounded request into private storage, rechecks the image capability, validates the wire record and target bounds, and executes one opaque replacement. The provider cannot substitute another image from the request.
4. The 16-byte completion contains a status, reserved zero bytes and a pixel count. The caller checks that a success count equals the requested area. A denied or invalid request has zero count. A queue-level failure to publish the response disables further execution on that endpoint. An uncertain mutation must never be blindly replayed.

The generation-1 schema is scoped to this operation. It does not settle a public GPU object ABI. The existing queue binds a typed notification to authorized peers and checks generations on use. Its payload remains untrusted. The host test does not establish a cryptographically authenticated data plane between running guests. [Render schema](../../../packages/interfaces/org.mrml.interface.graphics.render/1.mri) · [Provider](../../../packages/services/graphics/src/render_queue.rs) · [Common peer queue](../../../packages/system/kernel/src/component_queue.rs)

## What passed on 2026-11-29

| Evidence | Observation |
| --- | --- |
| Hosted, native Windows gnullvm and Arch Linux in WSL2 | Two wire tests and ten graphics service tests passed on each host. Five service tests exercise the staged endpoint. An exact 2-by-2 rectangle in a 4-by-2 BGRA image produces four opaque colored pixels, preserves neighboring pixels and row padding, and returns count 4. |
| Hosted negative cases | Reject a grant for the wrong object, read-only or overbroad grants, invalid backing length, a revoked grant after slot reuse, a foreign notification, revoked peer authority, replay, a truncated call, unknown operation and out-of-bounds geometry. No denied operation writes pixels. |
| Signed nested KVM regression | The MRML-native graphics diagnostic rebuilt and its existing one-guest execution test passed. That guest executes private CPU operations. The staged queue was not connected to another VM in this run. |
| WHP, live client/Graphics pair, compositor or physical output | No new evidence. A host-process test on Windows does not exercise WHP. No frame was handed to a compositor by this route. |

With the pinned Oracle 5 environment in [CPU reference](CPU_REFERENCE.md), these were the exact package commands.

```text
.\target\debug\mrml.exe test org.mrml.interface.graphics.render --target windows --release
.\target\debug\mrml.exe test org.mrml.service.graphics --target windows --release
./target/linux-bootstrap/debug/mrml test org.mrml.interface.graphics.render --target linux --release
./target/linux-bootstrap/debug/mrml test org.mrml.service.graphics --target linux --release
./target/linux-bootstrap/debug/mrml build org.mrml.service.graphics --target native --release
MRML_GRAPHICS_CPU_PROBE=target/mrml-native/mrml_native-x86_64-unknown-uefi/release/mrml-graphics-cpu-probe.efi ./target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact native::launch::tests::graphics_cpu::live_signed_graphics_cpu_transfer_render_compute --nocapture
```

The MRML frontend regenerated the Rust projection from the canonical LF-encoded schema. After Rust formatting it matched the checked-in projection. The interface fingerprint is `32fc043ed892e54ed341b0081a9d8a15bd88999272df92c9ffe2bbcf91bff8e8`. [Hosted integration tests](../../../packages/services/graphics/src/render_queue/tests.rs)

## Remaining runtime dependency

The signed GUI probe image enters userspace and exits. Its hosted client library can encode surface commits, but its guest entry has no projected Graphics call endpoint. The Graphics package now includes a separately signed userspace service image with buffered IPC. The runner still needs to install its scoped cross-VM endpoints and target. [Guest package and diagnostic result](GUEST_HANDOFF.md) The KVM and WHP representative application runners exercise specific lifecycle probes. The existing two-VM queue fixtures do not instantiate this ordinary app/service pair from a release or own an admitted image on the compositor's behalf. [GUI guest entry](../../../packages/apps/gui-probe/src/main.rs) · [Graphics manifest](../../../packages/services/graphics/mrml.toml) · [Isolation placement](../../ISOLATION_PLACEMENT.md)

Ordinary release acceptance must launch distinct client and Graphics service identities from an admitted release, issue a write-only image binding and authenticated directional endpoints, then deliver this same request and completion inside the respective guests. Retire or replace one endpoint and verify that the old command cannot affect the replacement. For presentation, separately grant a compositor-only read-for-presentation view, convey render readiness and release, and exercise the existing surface admission. A host reading the private image or treating the count as a present capability would skip this gate. [Desktop contract](DESKTOP.md) · [Compositor transport](../../../packages/services/compositor/src/transport.rs)

## Ready submission

A matching client can pass one to eight already available draws to `ready::exchange`. A singleton uses the original 92-byte request and 16-byte completion. For two through eight valid calls the transport adds an eight-byte version tag to complete v1 records. The largest request is 744 bytes and the largest reply is 128 bytes. The v1 schema and fingerprint continue to identify every nested operation. The ordinary smoke client still draws a single rectangle. The admitted bridge has a separate ready entry for explicitly matched endpoints. Its scalar entry accepts just one canonical call.

Gigakernel publishes the prefix and records into the existing 3,984-byte payload in one stop-and-wait slot. Its private request notification carries the ready count and published length. The response notification binds its length. Collection returns the existing credit. The ready count caps a turn at eight operations. For the ordinary 4×2 bound target that permits at most 64 pixel writes across eight full-target draws. Scheduler accounting and exact per-row kernel writes still apply. There is no timer, polling loop, extra mapping, device grant or transfer. [Kernel queue](../../../packages/system/kernel/src/component_queue.rs) · [Wire grouping and client exchange](../../../packages/interfaces/org.mrml.interface.graphics.render/src/ready.rs)

The peer bridge checks admission, directional signal grants and current generations at every transition, validates each canonical call before publication, and checks the private request and response snapshots. A local encoding failure belongs to its own draw. Target-bounds errors and write denials occupy their original result positions. Each accepted draw rechecks image authority, and partial output or uncertain delivery ends the turn without replay. The owner must retire an uncertain target. [Admitted pair](../../../packages/services/graphics/src/peer_pair.rs) · [Guest renderer](../../../packages/services/graphics/src/guest_service.rs)

### Hosted evidence on 2026-12-02

A routed-pair regression exercises the guest renderer with eight overlapping draws, including a bounds rejection. Eight scalar submissions and one group produced byte-identical images and ordered completion bytes. It also checks the occupied slot, short reply and duplicate collection. Separate tests deny a write check between draws, withdraw the real target grant before a queued group, fail a row after earlier progress, compare exact scalar bytes, validate the whole reply before publication, and reject shortened shared-page extents. These tests execute in a host process.

The timing test uses the implemented kernel queue, CPU render provider and typed client exchange on one pinned Linux thread. The direct mode uses the same CPU rasterizer. Each draw writes four pixels to a 4×2 padded BGRA image. Each mode processes the same colors, overlaps and order and checks its final output against the other modes. Six rotations per group size each measure 4,096 groups after 256 warmup groups. Results below are medians of the six per-run statistics. Throughput uses summed timed dispatch intervals and excludes input generation, sorting and startup. The timer cost matters most for the direct singleton.

| Ready draws | Dispatch | Million draws/s | Group p50 ns | Group p95 ns | Group p99 ns | Completed exchanges/group |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Direct | 52.14 | 19 | 20 | 20 | 0 |
| 1 | Scalar queue | 6.70 | 139 | 162.5 | 164.5 | 1 |
| 1 | Ready queue | 7.07 | 139 | 141 | 153 | 1 |
| 8 | Direct | 125.17 | 63.5 | 64.5 | 65.5 | 0 |
| 8 | Scalar queue | 7.64 | 1,020 | 1,046.5 | 1,201.5 | 8 |
| 8 | Ready queue | 23.30 | 340 | 351 | 358 | 1 |

The median paired speedup for eight ready draws was 3.04×, with a 3.01–3.89× range. Ready dispatch reached 18.6% of direct throughput on this tiny workload. Singleton median p50 was identical. The singleton test uses back-to-back arrivals and cannot establish idle CPU or interactive latency. The sequence deltas count consumed exchanges. Neither a thread handoff nor a guest transition is required by this harness. [36 per-run observations](READY_SUBMIT_HOSTED.csv) · [Benchmark source](../../../packages/services/graphics/src/render_queue/tests/ready_bench.rs)

The host was Arch under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, on an Intel i9-13900KF. Logical CPU 4 was in the allowed 0–31 mask. Base revision was `26a5df8fb638e608ccae8bb8685f53c44f724909`, with the changes accompanying this report. Reproduce from the checkout root using the compiled MRML frontend on PATH and the pinned Oracle 5 toolchain.

```sh
mrml test org.mrml.interface.graphics.render --target linux --release
mrml test org.mrml.system.kernel --target linux --release
mrml test org.mrml.service.graphics --target linux --release
taskset -c 4 target/mrml-native/linux/release/mrml_graphics_tests --ignored --exact render_queue::tests::ready_bench::direct_scalar_ready --test-threads=1 --nocapture
mrml build org.mrml.app.graphics-client --target native --release
mrml build org.mrml.service.graphics --target native --release
```

The Windows release suites passed 4 interface, 827 kernel and 38 Graphics tests. Arch passed 4, 828 and 38 respectively. Both Graphics suites leave three opt-in cases outside the default run, including this timing test. Both ordinary native images built. No signed guest run or physical test was performed for this change.

### Historical hosted correctness

A separate hosted correctness test ran 256 groups of eight draws in each mode.
Scalar submission used 2,048 exchanges and ready submission used 256. Both
produced identical final 4×2 RGBA8 pixels and performed 2,048 per-draw write
authorization checks. After the first 32 groups, each mode performed 1,792
authorization checks and 3,584 row writes. The test checked that each
authorization preceded the two expected row writes for that draw.

### Ordinary two-guest acceptance

Both ordinary package manifests at this revision classify their roles as `unsupported-blocker`. The missing integration is a verified supervisor that installs both release-admitted local peer endpoints and the live owner's target grants, authenticates complementary task delivery across the guests, activates both roles, and retires the pair on revocation. The existing signed two-guest handoff and the archived development supervisor fixture have different authority and evidence scopes. [Documented launcher dependency](GUEST_HANDOFF.md) · [Client manifest](../../../packages/apps/graphics-client/mrml.toml) · [Graphics manifest](../../../packages/services/graphics/mrml.toml)

Once that route exists, run the identical ready workload at counts one and eight, changing only grouping. The ordinary smoke image executes one draw and the service exits after one turn. A timing workload must keep both admitted instances, target and grants live for the same eight draws in both modes. Exclude launch from steady state and report it separately. Use matched core placement, at least 30 seconds idle, sparse interactive arrivals, 60 Hz frame bursts, a saturated renderer and contested placement. Rate-limit both modes identically for switches per second, and also report per-completed-draw counts and busy throughput.

Record guest task switches, hardware VM exits and entries, vCPU sleep-to-runnable transitions, host OS context switches and delivered interrupts separately. Record per-peer and VMM CPU, direct-render cost, p50/p95/p99 arrival-to-ack, frame intervals and missed deadlines. An unavailable counter stays unavailable. For this four-pixel workload propose requiring identical output and statuses, at least 20% higher saturated throughput, at least 25% lower measured host switch rate at matched load, sparse p99 within 5%, idle CPU within 0.1 percentage point of a core and no increase in missed frame deadlines. Physical presentation and realistic large-frame throughput require separate measurements.

Patent review: NOT_TRIGGERED. This change uses bounded fixed-record packing and the existing one-slot queue, notifications and grants. [Review log](../../patents/REVIEW_LOG.md)
