# Q8_0 matrix-vector dispatch

**PARTIALLY IMPLEMENTED.** The Graphics service accepts one bounded matrix-vector command over resolved private views. A signed device-free diagnostic exercises the CPU implementation in a VM. An opt-in hosted CUDA provider executes the same command against a driver-owned stream. Ordinary application-to-compute IPC and an admitted GPU endpoint for the service VM are still open. The render interface keeps its existing fingerprint. [Service command](../../../packages/services/graphics/src/matvec.rs) · [CUDA adapter](../../../packages/gpu/tensor/src/cuda/graphics_matvec.rs)

The hosted readiness check now completes a CPU request before publishing GPU availability. [Signed completion ordering and subsequent real CUDA execution](CPU_FIRST_READINESS.md)

## Command and scheduling

A row consists of GGML Q8_0 blocks, each containing a little-endian binary16 scale followed by 32 two's-complement bytes. For each row, multiply each decoded weight by the corresponding FP32 activation and sum into one FP32 output. The plain CUDA symbol shares the existing half-warp reduction with the soft-capped vocabulary kernel. Only the vocabulary entry applies the final activation. Input views must be exact and disjoint from the output. The service checks finite inputs and scales, whole blocks, checked products, at most 1,024 rows and 4 MiB per view. A nonfinite result fails before publication. FP32 reduction order can differ between processors.

The service opens one `Selector::begin` scope per utterance or independent stateless request. It calls `dispatch` with the same validated command for either backend. The service supplies the matching CPU sample, optional provider and remaining deadline. Clients and model data cannot supply a driver symbol, timing policy, pointer or capability through the command. [Selector and outcome](../../../packages/services/graphics/src/matvec/latency.rs)

| At the first dispatch in a scope | Selection |
| --- | --- |
| No admitted GPU provider | CPU, with reason `CpuOnly` |
| Shape mismatch, missing required phase, unknown CPU time or estimate overflow | CPU, with reason `UnknownLatency` |
| Only one estimate meets the deadline | Choose that backend, with reason `Deadline` |
| Both estimates miss | Execute the faster best-effort path and report `PredictedDeadlineMiss` |
| Both meet the deadline, or no deadline supplied | Change the prior backend only for savings greater than both 10% of its estimate and 50 μs. Report `Hysteresis` when retaining it inside this margin. |

The GPU estimate adds queue wait, compute through synchronization, activation upload and result readback. It also charges setup on a cold binding and weight upload on a nonresident binding. Observations must describe the same shape and live provider. The hosted adapter opens candidates without allocating GPU memory. A separate explicit calibration on synthetic data can seed a provider. It measures the fence on its exclusive stream, CPU-to-device and device-to-CPU copies, and launch through completion. Its next forecast uses the last completed sample. A new same-shape binding can inherit those observations while charging its own setup and upload. These estimates describe this stream and are sensitive to contention and driver scheduling.

Each live scope pins its first successful choice. Exclusive borrowing serializes these synchronous calls. A GPU writes private staging, fences and reads back before the service publishes one complete result. Provider failure or an invalid result ends the scope. Stateful callers must discard or recover their utterance state before opening a new scope after loss. The hosted adapter binds one immutable matrix per provider. Extending it to a model’s whole layer set requires separately bound weights and cache ownership.

## Measured on 2026-12-01

Windows, Intel Core i9-13900KF and RTX 5070 Ti, driver 621.40, compute capability 12.0. Inputs and weights were synthetic. Each row shows nine wall-time samples after preparation. CPU includes scalar command dispatch. Hosted CUDA includes activation transfer, kernel, fence and readback, with weights already resident. The last column reports the actual selector decision and its GPU forecast, which uses the latest phase measurements. These are individual projection measurements on this host.

| Rows × columns | CPU median / max, μs | CUDA median / max, μs | Selected backend and GPU estimate, μs |
| --- | ---: | ---: | --- |
| 9 × 64 | 0.2 / 1.8 | 27.1 / 74.3 | CPU, lower latency, 22.4 |
| 320 × 960 | 110.3 / 110.5 | 43.2 / 72.8 | CPU, hysteresis, 70.3 |
| 960 × 2560 | 900.8 / 927.5 | 57.9 / 152.9 | GPU, lower latency, 57.6 |

The first provider initialization took 71.189 ms in this run. For 960 × 2560, the observed setup and weight upload were 144.7 and 398.7 μs. A fresh nonresident binding selected the GPU with a 617.5 μs forecast and returned the checked result. Every shape also passed an explicit GPU-to-scalar comparison with tolerance `0.005 + 0.00001 × abs(reference)`. Separately, deterministic policy fixtures cover unavailable phases, overflow, pinning, deadline override and failed-output preservation. [Hardware diagnostic](../../../packages/gpu/tensor/examples/graphics_q8_matvec.rs) · [CPU and policy tests](../../../packages/services/graphics/src/matvec/tests.rs)

## Reproduction and evidence

Use the pinned Oracle 5 toolchain and compiled MRML frontend. Run from the checkout root.

```text
mrml test org.mrml.service.graphics --target windows --release
mrml test org.mrml.service.graphics --target linux --release
mrml build org.mrml.library.tensor --target windows --feature-profile cuda --release
target\mrml-native\windows\release\graphics_q8_matvec.exe
mrml build org.mrml.library.tensor --target cuda-nvidia --gpu-arch sm_120 --release
mrml build org.mrml.service.graphics --target native --release
mrml test org.mrml.system.vmm-whp --target windows --release
mrml test org.mrml.system.vmm-kvm --target linux --release
```

Windows and Linux each passed 33 default Graphics tests and the separately selected signed-role test. The default VMM suites passed 29 WHP and 27 KVM tests. The existing two-guest signed render/revocation check passed on nested KVM. Follow the signed [CPU validation](CPU_REFERENCE.md) and [queue validation](GUEST_HANDOFF.md) procedures. Both VMMs executed the identical CPU probe, which checks the Q8_0 result −48 and CPU selection before issuing its final completion marker. The PE SHA-256 was `21083be202877dc0410ee6f7b73f7cea0827762a0ce682c58f873df7e615ffc2`. Its one-time test envelope SHA-256 was `2eefd189ebea6606d6a24c640af462a53f4f163cff5c60e296495ebdc90ceedf`.

## Ordinary guest transport boundary

At signed checkpoint `20a45f2c696072eea49b9b228eb6cd3922350568`, the ordinary Graphics interface advertises one operation, `replace_opaque`. The disposable desktop launcher prepares a guest with its enumerated desktop devices. It does not project an authenticated GPU compute endpoint. The focused hosted contract test submits a complete rectangle frame under an unsupported operation number. It checks the matching operation on the reply, the typed `InvalidRequest` result and every byte of the original target. This exercises the render queue on Windows and Linux. [Schema](../../../packages/interfaces/org.mrml.interface.graphics.render/1.mri) · [Contract test](../../../packages/services/graphics/src/render_queue/tests.rs) · [Development launcher](../../../packages/tools/vmm/desktop/src/main.rs)

WHP provides an ordinary signed-image GPU ring mapping primitive. Both VMM benchmark runners instead call `prepare_kernel_gpu_guest` and authenticate a CUDA bundle against the embedded PTX. The standalone boot benchmark sends `BenchmarkAdd` with element and iteration counts. The host runner owns both synthetic inputs and the output, synchronizes CUDA and compares each sum with 3.75. The authenticated completion carries a request ID and elapsed nanoseconds. The kernel guest checks its request ID and a nonzero duration. Its reply contains neither the sum nor an output-buffer reference. Boot entropy and the benchmark doorbell belong to that diagnostic. [Guest sender and receiver](../../../packages/system/bootloader/src/main.rs) · [WHP runner](../../../packages/tools/vmm/whp-run/src/main.rs) · [KVM runner](../../../packages/tools/vmm/kvm-run/src/main.rs)

An ordinary guest known-answer test needs an owner-granted compute endpoint tied to the admitted guest and a way to read the result. For a single element, the completion could carry the sum directly or identify a bounded, guest-readable result view tied to the request. The smallest test would submit one synthetic addition, await the matching fenced completion, and compare the returned 3.75 in the guest. A separately well-formed unsupported operation on that compute endpoint should receive an ordinary rejection. Measure guest submission-to-reply wall time and host CUDA work separately. Mapping two rings alone supplies neither the endpoint authority nor the result contract. The ordinary guest GPU and subsequent Q8_0 gates remain open.

### Ordinary compute service interface

Generation 1 of `org.mrml.interface.graphics.compute` defines a one-shot Q8_0 row for an owner-selected set of 34 weight bytes. The service binds the verified application image, staged launch, live admission and active projection for one launch incarnation. The owner must have already projected a dedicated `VirtualGpu` object with exactly `EXECUTE`. Other projections must use distinct objects. The service takes custody of the leaf until collection, withdrawal or teardown. [Compute schema](../../../packages/interfaces/org.mrml.interface.graphics.compute/1.mri) · [Service handler](../../../packages/services/graphics/src/compute_endpoint.rs)

The dispatcher supplies the authenticated source and a service-owned snapshot of the authorized input. `submit_row` reads exactly 32 little-endian FP32 activation values and returns a single fence after the selected provider completes and authority is rechecked. The admission-time budget comes from the owner's monotonic nanosecond clock and expiry. `collect_row` requires that same live grant, launch and fence. It returns the FP32 result bits, selected backend and selection reason once. The owner retires the binding on teardown or withdrawal. It can also retire an idle binding at expiry. Expired submissions and collections release the result and grant when observed.

The hosted signed-application test uses the real admission, projection, budget and capability types. It checks a row of 32 signed weights of −1, scale 0.5 and activation 3, yielding −48 on CPU. It covers a second launch of the same signed image, a render grant, mismatched fence, expiry during submission and before collection, explicit withdrawal, route retirement, loss of the pending result on drop and an interface-only projection. Supply a development-signed Graphics application envelope in `MRML_COMPUTE_APP` and the separately trusted application root digest in `MRML_GRAPHICS_CLIENT_ROOT`. Run the release Graphics suite, then its test binary with `--ignored --exact compute_endpoint::tests::signed_app_scoped_row_lifecycle`. [Lifecycle test](../../../packages/services/graphics/src/compute_endpoint/tests.rs)

The CPU adapter takes custody of one 128-byte activation at installation. The client
encodes the generated submit or collect request in a 72-byte `mrml-call-v1`
header with a 16- or 8-byte body, respectively. The dispatcher validates the
header and view against its own snapshot, and returns a 16-byte completion.
Each call requires the authenticated source endpoint and presented capability
from the ingress. Neither is encoded in the frame. The adapter constructs a
CPU-only session. Withdrawal between submit and collect discards the private
result and revokes the leaf. [Wire adapter](../../../packages/interfaces/org.mrml.interface.graphics.compute/src/frame.rs) · [CPU dispatcher](../../../packages/services/graphics/src/compute_endpoint.rs)

On 2026-12-01 the hosted signed lifecycle test exercised the complete frames
on Windows and Arch using Graphics application envelope SHA-256
`f560dfb04abe08637266008152b7fe01a4ff483df20294559f3fe3ad3c129e51` and
its independent development root. Both decoded the exact FP32 value −48,
backend `CPU` and reason `CpuOnly`. The same-image sibling and render SIGNAL
handle were denied. Withdrawing the execute leaf before collection made the
pending result unavailable. The application image established fixture identity;
the hosted test process issued the calls.

On base `df129f07f2d6d7ca74703f6a618525a0220eee45`, the KVM and WHP
application projection owners install only `InterfaceTransport/SIGNAL`.
The signed client and service declare the render interface. Live compute needs
an owner-selected compute route with its own projected `VirtualGpu/EXECUTE`
leaf and an ingress that associates the scheduled sender with the retained
application incarnation and copies its authorized activation into private
storage. A sender task ID alone does not establish that association. The next
guest check is a signed application collecting −48 through that route.

#### Scheduled caller on the guest side

The opt-in `application_probe` supervisor retains the scheduler, the exact task
it created, the mapping plan derived from the verified application image, and
the page tables it installed. Before CPL3 entry it checks each planned mapping
against the installed leaves. At the exit trap it checks the scheduler's current
task, the saved task root and the CPU's active CR3 against that same owner. It
rechecks the leaf frame and permissions before accepting the frame, terminating
the task and dropping the owner. The hosted launcher subsequently destroys the VM
and retires its projection. The check concerns this guest's CPU mappings;
it does not establish cross-VM ownership or DMA exclusion.
[Guest-local owner](../../../packages/system/bootloader/src/application_task.rs)

On 2026-12-01 Windows WHP and Arch nested KVM ran the same signed ASLR probe
application (envelope SHA-256
`b5f35ebb7ed7141aad5208f11666030901d0c91a845944dc968976f8aa485a43`).
The revised supervisor PE had SHA-256
`c33474f8168d1558847c4d504fa6aad2074377243c9fdf8b29d8bbe2046154b1`;
the single-use development-signed kernel package had SHA-256
`07397e0883f986a4a14da15deee53fedf5bec470d6aca9f8b3a7837abbe2f279`.
Both runners observed one admitted application, zero native fallbacks, and
the expected signed-kernel sequence through CPL3 exit and teardown:

```text
mrml-kvm-run kernel.mrp package.public kernel.public 1 application-aslr-probe application.signed application.public 1
mrml-whp-run.exe kernel.mrp package.public kernel.public 1 application-aslr-probe application.signed application.public 1
```

Separately, both launchers' `--verify-task-package` entry checked the
development packages and executables for `org.mrml.app.graphics-client`
(application, purpose `client`, version 1) and `org.mrml.service.graphics`
(service, purpose `provider`, version 1) against their respective public
roots. Neither Graphics executable ran in the ASLR probe.

This profile has one task and zero capability slots. Its exit observation
conveys no sender or mapping authority to the host. A compute ingress still
needs an owner-selected, authenticated application/service pair, a dedicated
execute leaf bound to that pair, and a checked transfer from this scheduled
caller into the service's private activation. No guest submitted or collected
a compute result in these runs.

#### Preparing an application and service in one recovered deployment

The configuration service's opt-in `prepare_application_service` takes the
installed two-member deployment owner, its activated generation and catalog,
and one separately verified executable per role. It checks the package/domain
assignments, image kinds and digests, placement limits, interface fingerprint
and generations before reserving the application and service in the owner's
admission table. It materializes each PE into an exclusive, exact-size staging
buffer. The preparation keeps the verified identities and both domain slots
until drop. If the second reservation fails, the client slot is cancelled.
If a load fails, both slots are cancelled and both buffers are cleared.

**Hosted evidence, 2026-12-01.** On Windows and Arch with Oracle 5
(`df75c16c97e310baa8accd9e056daa44cc2450c2`), the configuration suite
exercised second-slot failure, second-load failure, release placement denial,
reuse and cleanup. The separately invoked test staged the existing signed
Graphics client and provider under a disposable fixture release using their
render interface. It compared both full loaded images and virtual entries on
each host. SHA-256 of the client envelope was
`f560dfb04abe08637266008152b7fe01a4ff483df20294559f3fe3ad3c129e51`
and of the service envelope
`34b8c6e01ee1934c6344f297469e89903f0f128b39a391594a1562e4e7bf447f`.

Reproduce with `mrml test org.mrml.service.config --target windows --release`
or the Linux target. Set `MRML_GRAPHICS_SIGNED_PACKAGES` to the public fixture
directory containing `app.signed`, `service.signed`, `app.public` and
`service.public`. Run the resulting `mrml_config_tests` binary with
`--ignored --exact tests::mixed_images::recovered_signed_graphics_pair_stages_and_unwinds`.

The configuration service keeps both roles unpublished throughout preparation.
The following Linux launcher step exercises custody of their private backing.

#### Linux launcher custody before vCPU entry

The opt-in KVM launcher adapter borrows the prepared pair and exclusively
holds its caller's RAM ledger and capability space. It charges the pool for
each complete signed image, creates a distinct KVM VM for each role, and
registers one guest-read-only image slot in each VM. Both slots can start at
the same guest-physical address because the VMs have separate address spaces.
Before reporting success, the launcher compares every image byte in the
registered host backing with the corresponding recovered PE staging buffer.
The visitor receives no VM handle or guest address. Both VM handles close
before either charge is returned. [Launcher implementation](../../../packages/tools/vmm/kvm-run/src/mixed_custody.rs)

The disposable Arch test uses the public Graphics envelopes identified
above. It checks for two additional Linux KVM VM descriptors simultaneously
and zero additional vCPU descriptors. With the pool one page short, provider
allocation fails after the client slot is installed. The test checks that
the descriptor count returns to baseline and the pool carries zero object
pages after both outcomes, then repeats with a fresh recovered pair.
Build with `mrml test org.mrml.tool.vmm-kvm-run --target linux --release`.
With `MRML_GRAPHICS_SIGNED_PACKAGES` set as above, run the resulting
`mrml-kvm-run_bin_tests` with
`--exact --ignored mixed_custody::tests::signed_pair_holds_then_retires_two_private_vms`.
[Disposable custody test](../../../packages/tools/vmm/kvm-run/src/mixed_custody/tests.rs)

Ordinary compute launch still requires a verified supervisor and private
execution layout for both roles, atomic admission of the runnable pair, an
eligible release selecting compute, a dedicated execute lease and authenticated
task ingress. The production Graphics manifests declare render. This custody
test stops before guest instruction execution, IPC and result collection.

#### Stopped KVM boot contexts for both roles

The device-free development launcher can now construct both private task
layouts under the recovered pair using the existing application boot record
and a single-vCPU service boot record. The service attachment checks its
signed envelope, role, image version, measurement, preferred base, entry,
page count and W^X mapping plan before installing the backing. The unpublished
kernel root maps the envelope read-only and the private table arena writable.
Attachment verifies both leaves before the guest can leave the constructor.
These records use the development handoff format. [KVM boot attachment](../../../packages/system/vmm/kvm/src/native/launch.rs)

Each domain needs its own CPU reservation and enough pool capacity for its
kernel, task, envelope, handoff, stacks, tables and MRML control storage.
The launcher checks the stopped register state through KVM and compares the
private task images with the recovered staging buffers. It closes both VMs
and vCPUs before returning the RAM charges. The caller retains both CPU
reservations until it releases them. [Pair construction](../../../packages/tools/vmm/kvm-run/src/mixed_custody/boot.rs)

To reproduce, use the same Arch runner test binary and public task fixture
as above. Set `MRML_GRAPHICS_SIGNED_SUPERVISOR` to the directory containing
`launch-kernel.public` and `launch-kernel.signed`. The retained development
kernel envelope has SHA-256
`aadfe562e51230dced8a9a15b4a09c98eb1c013b0d41608dae5b48527725b321`.
Run the binary with
`--exact --ignored mixed_custody::tests::boot::recovered_pair_owns_two_stopped_supervisor_vcpus`.
The checks cover simultaneous handles, a provider assigned the client's CPU
reservation, substitution of the client envelope, cleanup and a second fresh
pair. On Arch KVM on 2026-12-01, the successful case held two VM descriptors
and two vCPU descriptors above baseline. Each vCPU had the expected kernel RIP,
privilege level and CR3. The success and both refusal cases returned to the
baseline descriptor count and zero charged object pages. The owner released
both CPU reservations. No guest instructions ran in this test. [Test source](../../../packages/tools/vmm/kvm-run/src/mixed_custody/tests/boot.rs)

The two-member fixture release selects the Graphics render client and provider.
It carries no separately authenticated selection of a runtime supervisor.
The normal kernel also halts after checking the retained service source and
DMA inventory. The missing entry transition must bind the owner-selected
supervisor to the accepted release, hold private backing protection through
retirement, install the matching task, and obtain a CPU runtime slice. The
stopped registers identify the kernel's initial instruction pointer. They do
not establish that either CPL3 task ran or returned a compute result.
[Supervisor binding](../../../packages/system/kernel/src/boot_service.rs)
[Normal kernel entry](../../../packages/system/bootloader/src/normal_boot.rs)

The existing device-free application probe accepts only `SyscallRequest::Exit`
at its task trap. The service-preemption probe using a verified `ServiceLaunch`
also schedules a second context at the service entry plus `0x80`. Neither
supplies a single ordinary Graphics task with its scheduled IPC context.
A compatible development supervisor needs to consume the matching task record,
schedule that one entry, and retain its identity across the first syscall.
[Guest startup and trap handlers](../../../packages/system/bootloader/src/main.rs)

Patent review: NOT_TRIGGERED. This preparation reuses private KVM memory slots,
the existing PE mapping and handoff formats, and existing CPU and RAM budgets.
[Review log](../../patents/REVIEW_LOG.md)

### Device-free development release for the Graphics service

**PARTIALLY IMPLEMENTED.** Config can recover a separately signed development
SystemRelease for these exact worker images and export the selected provider
handoff as a public input to a supervisor build. The fixture uses generation
33, two distinct microVM-only roles, and only the version 1 render interface.
The assembler checks both package signatures, exact package names, classes,
x86_64 payload purposes, inner image signatures and versions. The MRML release
tool signs the three resulting records using a separate one-use fixture key.
[Fixture assembly and recovery](../../../packages/services/config/src/config/development_release_tests.rs)

The recovered pair retains its catalog resolution. Export requires the
matching release identity, including its signer, signed content and inventory.
The 344-byte `ComponentServiceLaunchHandoff` names the exact client and
provider payloads, domain, interface object, placement, interface fingerprint,
and system, policy, interface and provider generations. Export issues zero
capabilities. A live supervisor must separately authenticate its scheduled
local transport peer, project the owner's reply SIGNAL and target WRITE leaves,
and withdraw them before backing reuse.
[Config pair lifetime](../../../packages/services/config/src/config/mixed_pair.rs) ·
[Provider entry registers](../../../packages/services/graphics/src/service_main.rs)

Reproduction uses the compiled release-mode Config test binary on Windows or
Arch. Set `MRML_GRAPHICS_SIGNED_PACKAGES` to the two fixture packages and their
four public roots. Use a new private temporary directory for this run.
`MRML_GRAPHICS_FIXTURE_RECORDS` names a new child directory. Prefix each test
name below with `tests::mixed_images::development_release::`.

1. Run `mrml test org.mrml.service.config --target linux --release`, then
   `mrml_config_tests --exact --ignored <prefix>assemble_records_from_verified_graphics_roles`.
2. In the private fixture directory run `mrml-sign keygen release.private release.public`,
   then `mrml release system-create records/generation.mrmlbin records/interfaces.mrmlbin records/runtime.mrmlbin release.private graphics.mrs`
   and `mrml release system-verify graphics.mrs release.public`. The signer
   consumes the one-use private file.
3. Set `MRML_GRAPHICS_FIXTURE_RELEASE` and `MRML_GRAPHICS_FIXTURE_RELEASE_PUBLIC`
   to those public files. Run `mrml_config_tests --exact --ignored <prefix>recover_external_release_for_exact_graphics_roles`.
   Set `MRML_GRAPHICS_FIXTURE_HANDOFF` to a new output filename and run
   `mrml_config_tests --exact --ignored <prefix>export_recovered_service_handoff`.

On 2026-12-01 the 99,451-byte development release had SHA-256
`6d92a82a27a2d2dc6ef0164e3140be3401c6c69069ce0a639d6351ea1261a22e`.
The recovered handoff had SHA-256
`ca714bf5b124a2fbeae39bdef5f0747123556235fbaf47dfc1d630b6d6041ba3`.
A fresh signing key changes the release identity. Windows and Arch used the
same signed release with Oracle 5. This is hosted release, placement and
handoff evidence. Guest execution, grant delivery and task retirement require
a separate test. Compute dispatch remains outside this render fixture.

Patent review: NOT_TRIGGERED. This step reuses the SystemRelease encoding,
existing signature verifier, catalog resolver and component launch handoff.
[Review log](../../patents/REVIEW_LOG.md)

## Exact model formats and remaining work

The inspected SmolLM2-360M-Instruct GGUF v3 SHA-256 was `48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201`. Its architecture metadata says `llama`, its embedding length is 960, and its first attention-key and feed-forward down weights use type 8 at the two larger shapes above. Running this tokenizer, transformer, KV cache and decoding loop together needs a compatible model loader and separate inference parity evidence.

### Real SmolLM2 gate projection on CPU

The hosted validator checks the complete 386,404,992-byte artifact against SHA-256 `48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201`. It resolves dimensions from the GGUF v3 `llama.*` metadata. The file declares a width of 960, 32 blocks, a feed-forward width of 2,560, 15 query heads, 5 KV heads, 64 rotary dimensions, an 8,192-token context and a 49,152-entry vocabulary. The file has neither generic nor Gemma dimension keys. The existing full-model loader consults those keys and defaults to width 2,816 and 30 blocks. This check reads the tensor through the GGUF parser and never constructs that model. [Validator](../../../packages/tools/graphics-projection/src/runtime.rs) · [Full-model loader](../../../packages/gpu/tensor/src/model.rs)

Block 0's `ffn_gate.weight` is GGML type 8, with 960 contiguous input weights in each of 2,560 rows. It begins at file byte 54,536,832, occupies 2,611,200 bytes and has SHA-256 `05b6bd694c63a43ae48eb75d5f7c0265a9549e0cace5e2c815bc9e06e71dab26`. The synthetic activation at column `i` is `((37*i mod 257) - 128)/128`. The Graphics service processes rows 0–1,023, 1,024–2,047 and 2,048–2,559 in that order, writing each tile into its slice of the final output.

The independent reference uses the tensor library's Q8_0 dequantizer and a full-width FP64 dot product on every row. A second GGUF reader decoded each scale as IEEE binary16 and each weight as a signed byte, accumulated products with Python `math.fsum` and hashed all 2,560 little-endian FP64 outputs. Both references produced SHA-256 `d2376292d3676956835033f6eaac0fc81dfc229044e8178aae5d26a719242ec0`. Each service output must be finite and within `0.00002 + 0.000002 * abs(reference)`. Windows and Linux both passed on the first pass and all nine subsequent passes. The largest observed absolute error was 0.00000946224.

Host measurements on 2026-12-01 used the same external model file on the Windows volume. The Linux run read that file from Arch under WSL2. These samples include the effects of host scheduling and filesystem caches. Each projection wall time includes binding and validating all three row views, CPU selection, scalar dispatch and result publication. Preparation and execution values are the three individual tiles from the median run. The model hash, metadata parsing, reading the owned tensor and computing the oracle all occur before this timing.

| Measurement | Windows | Linux under WSL2 |
| --- | ---: | ---: |
| Complete artifact hash/read | 1.083 s | 2.928 s |
| GGUF metadata and tensor directory parse | 289 ms | 26.598 s |
| Selected weight read into host memory | 1.160 ms | 11.511 ms |
| First full projection | 0.975 ms | 0.991 ms |
| Full projection, median / maximum of nine subsequent runs | 0.949 / 1.217 ms | 0.937 / 1.023 ms |
| Per-tile CPU preparation, median run | 28.8 / 27.2 / 8.9 µs | 20.4 / 17.3 / 8.6 µs |
| Per-tile CPU dispatch, median run | 353.1 / 353.6 / 176.8 µs | 361.8 / 352.6 / 176.5 µs |

Build `org.mrml.tool.graphics-projection` with `mrml build`, `--release` and `--target windows` or `--target linux`. Run `mrml-graphics-projection MODEL.gguf` from the resulting target's release directory. It uses the CPU-only Graphics session and validates the returned backend and reason for every tile. This CPU run performed no device transfer. The hosted GPU measurement follows below.

On base `2562846cd7795610f4fa0d5621b45b433be390d9`, both ordinary launchers request only the `InterfaceTransport` projection and supply its `SIGNAL` handle. The only call site for `OneShotRow::bind` in the source is the hosted lifecycle test. An ordinary signed application still needs the dedicated execute grant and a dispatcher that resolves its owned activation and routes both calls under a monotonic lease before it can collect −48. [WHP owner](../../../packages/tools/vmm/whp-run/src/main.rs) · [KVM owner](../../../packages/tools/vmm/kvm-run/src/main.rs)

### Real SmolLM2 gate projection on the hosted RTX

The opt-in `cuda` build profile and `--hosted-cuda` argument enable the existing device-0 host driver provider. The default build runs the CPU-only check. Build with `mrml build org.mrml.tool.graphics-projection --target windows --feature-profile cuda --release` (or `--target linux`) and run `mrml-graphics-projection MODEL.gguf --hosted-cuda`. The three providers each own one immutable row range, its weights and working buffers. Each full projection revalidates the three host views, uploads the 960-element activation once per tile, fences the launch and reads back every scalar. Every run checks all 2,560 outputs against the pinned FP64 reference above. A failed direct CUDA request terminates the check. [Three-tile driver check](../../../packages/tools/graphics-projection/src/hosted_cuda.rs) · [Provider timings](../../../packages/gpu/tensor/src/cuda/graphics_matvec.rs)

Windows and Arch under WSL2 executed sequentially on the same NVIDIA GeForce RTX 5070 Ti with driver 621.40 on 2026-12-01. Both ran the exact gate from the external artifact. The largest absolute error was 0.000001475215 for CUDA and 0.000009462237 for the same-process CPU comparator.

| All three tiles, host elapsed time | Windows | Linux under WSL2 |
| --- | ---: | ---: |
| CPU full projection, median of nine | 929.6 µs | 972.8 µs |
| Create three host bindings, before driver use | 49.5 µs | 47.9 µs |
| First direct CUDA projection in process | 92.579 ms | 999.191 ms |
| Of first projection, device/stream, kernel and working-buffer setup | 91.524 ms | 995.854 ms |
| Of first projection, allocate and upload all weights | 0.309 ms | 0.936 ms |
| Resident direct CUDA, median / maximum of nine | 348.3 / 447.0 µs | 351.3 / 520.2 µs |
| Resident adaptive dispatch, one full projection | 341.1 µs | 358.4 µs |

| Host-observed phases of the median resident run, summed across tiles | Windows | Linux under WSL2 |
| --- | ---: | ---: |
| Queue synchronization | 0.4 µs | 1.4 µs |
| Activation upload | 16.0 µs | 16.7 µs |
| Kernel launch through completion fence | 90.7 µs | 115.7 µs |
| Result readback | 128.1 µs | 173.2 µs |
| Additional weight uploads | 0 bytes | 0 bytes |

Full wall time includes validation, dispatch and timing overhead outside the named driver phases. Each reported cold run starts before the first provider execution in that process. OS and driver caches may already contain code or data. Model hashing, file reads, the reference calculation and the one-time creation of host bindings are timed outside the projection.

Before the provider had timings, all three independent stateless tile selectors returned `CPU / UnknownLatency`. After nine real resident CUDA samples, all three chose `GPU / LowerLatency`. The Windows CPU execution estimates in tile order were 352.9, 352.8 and 176.4 µs, versus observed GPU estimates of 90.4, 77.1 and 89.6 µs. On Linux they were 354.0, 352.9 and 176.6 µs versus 92.0, 91.2 and 89.6 µs. CPU estimates are per-tile medians from nine runs; GPU estimates are the last matching queue, compute and transfer observations before selection. Both adaptive runs passed the same all-row comparison. These are host-driver results for one feed-forward gate. Ordinary guest GPU transport and full voice latency remain open.

### Prerequisite for exact SmolLM2 generation

The pinned GGUF declares the GPT-2 tokenizer model, `smollm` pretokenizer, 49,152 tokens, 48,900 ordered merges and a chat template. It disables automatic BOS insertion and space prefixing. Token IDs 0, 1 and 2 are `<|endoftext|>`, `<|im_start|>` and `<|im_end|>`. The current full-model path uses Gemma-style, SentencePiece-normalized tokenization. The model-specific single-turn codec passed six upstream rendered-prompt, token-ID and round-trip checks on Windows and Arch. [Tokenizer parity and CPU generation prerequisites](SMOLLM2_TOKENIZER.md) [Current tokenizer and loader](../../../packages/gpu/tensor/src/model.rs)

The current graph also hard-codes a six-layer pattern of sliding/global attention, with 256- or 512-element heads. This GGUF has 15 query heads and five KV heads of width 64, giving query width 960 and key/value width 320. An architecture-specific execution path must implement the declared RoPE base of 100,000, RMSNorm epsilon of 0.00001, SiLU gate/up and tied token embeddings for the output projection. The next graph parity check should compare the same token IDs against a trusted execution of the same GGUF at one prefill position and one cached decode step, checking attention/cache dimensions, activations and all vocabulary logits before token sampling. No full-model inference was run here. [Upstream Instruct configuration](https://huggingface.co/HuggingFaceTB/SmolLM2-360M-Instruct/blob/29ba36fc600930f3cfe6e1a93ab43af299542dc4/config.json)

### Original English Zipformer

The original INT8 ONNX graphs were exercised in an offline streaming PCM test with two synthetic voices, silence, and final-only intent matching. [Transcription, latency and abstentions](ZIPFORMER_RECORDED_PCM.md)

The original English streaming transducer has separate encoder, decoder and joiner ONNX graphs, a BPE model and token IDs. The encoder identifies itself as Zipformer2 with six encoder stacks, `T=45` and `decode_chunk_len=32`. Its graph includes 264 dynamic-quantization nodes and 290 integer matrix-multiplication nodes. The decoder declares context size 2 and vocabulary size 500. The joiner declares dimension 512. These are properties of the downloaded graph files.

A true GGUF conversion needs a versioned Zipformer architecture description and matching runtime. Map graph operators, tensor layouts, per-tensor or per-channel scales, zero points, dynamic activation quantization, convolution, attention masks and each cache input/output into a documented execution contract. Preserve feature extraction, chunk stride, left context, subsampling and tail padding, blank ID, tokenizer IDs, decoder history and joiner search behavior. Record hashes for each source and reject unsupported graph variants or operators. Q8_0 blocks cannot stand in for the ONNX integer operator semantics.

Before publishing converted weights, run the three original graphs with ONNX Runtime as the oracle. Feed identical deterministic synthetic feature frames across several chunks, save each outgoing cache and feed it into the next chunk. Compare dimensions, integer states and token IDs exactly. Compare floating states and logits against a fixed documented error budget at every step. Cover silence, short and partial final chunks, reset and two independent streams. Compare blank decisions, emitted IDs, emission positions and final decoded text. Test synthetic PCM through the same frontend separately so feature extraction errors can be localized. End-to-end recognition accuracy and speech-to-action latency need their own evaluation.

Patent review: NOT_TRIGGERED for this bounded arithmetic and selection slice. It reuses Q8_0 scalar products, an existing reduction, duration comparison and an exclusive synchronous call. [Review log](../../patents/REVIEW_LOG.md)
