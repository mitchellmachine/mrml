# Acceptance, evidence and open decisions

**PLANNED gates.** Each row is a falsifiable acceptance condition. Record the exercised service, client and backend, exact source and package digests, command, inputs, platform, compiler, limits, expected and actual results, and loss/reset behavior. Use independent expected bytes and outcomes. For timing claims record the workload, samples, latency distribution and contention.

| Gate | Positive observation | Rejection or failure observation | Evidence required |
| --- | --- | --- | --- |
| GPU-0 transfer | Exact eight-byte vector and monotonic repeat in [Transfer](TRANSFER.md) | Overflow, alias, stale object or pool exhaustion leaves destination and unrelated budgets intact | Hosted CPU reference, then identical packaged guest on WHP and KVM |
| Queues and graphs | Reuse a sealed graph, join two ordered queues, bound outstanding tickets | Cycle, invalid second node, modified shared record, revoked binding or wrong session cannot execute. Lost completion never causes automatic duplicate work | Focused parser, lifecycle and race tests, then VirtualGPU |
| GPU-1 pixels | Exact two-row rectangle in [Desktop](DESKTOP.md), stride sentinel preserved, nontrivial sampling and alpha vectors | Reject stale attachment, illicit texture read, excess damage count and readback without content rights | Hosted CPU oracle, then VirtualGPU and compositor integration |
| Presentation | Atomic attachment, metadata and semantic revision, fractional scale change, render-ready and release independently observed | Hold the release point and attempt reuse. No early writer, cross-window observation or blocked trusted prompt | Two-client admitted desktop, separately record emulated or physical output |
| GPU-2 compute | Exact four integers in [Execution profiles](PROFILES.md) | Excess dispatch, wrong binding type, unproved memory effect, or graphics-only domain rejected | Hosted reference and WHP/KVM live small safe dispatch before native bring-up |
| GPU-4 rays | Known hit/miss and stable scoped IDs on identical scene | Invalid geometry, excessive work, stale snapshot or missing ray rights cannot produce hits | Later CPU reference, VirtualGPU and exact physical backend separately |
| Loss and cleanup | Revoke a child while a sibling remains usable. Reset the device, fail old points, re-admit a fresh generation, return every safe charge | Race a submit with revocation, interrupt cleanup, inject a late completion. Quarantined storage stays inaccessible | Fault injection and VirtualGPU. Physical DMA quiescence needs exact device/IOMMU evidence |
| Accessible recovery | With acceleration lost and monitor off, recover status, focus, trusted identity, prompt action and result locally using the same semantic objects | Stale interaction or inspection without interaction rights denied. Secrets stay redacted for Braille, speech and AI | Semantic fixtures, monitor-off sessions, separate physical-device and disabled-user evidence |

### Current evidence boundary

At baseline `60a10698`, the one-use mediated data-plane binding and authenticated queue tests are **PARTIALLY IMPLEMENTED** foundations. The generation-1 surface codec, geometry checks, fixed registry and bounded compositor transport have focused source tests. The QEMU desktop scanout record covers the specific signed desktop and emulated output in the repository README. None of these exercises a complete native graphics-service API. [Queue tests](../../../packages/system/kernel/src/virtual_gpu/tests.rs) · [Graphics admission and tests](../../../packages/system/kernel/src/graphics.rs) · [Surface transport](../../../packages/services/compositor/src/transport.rs) · [Baseline evidence](../../../README.md)

The [CPU reference backend](CPU_REFERENCE.md) now has focused Windows/Linux tests and a signed nested-KVM diagnostic for bounded transfer, opaque rectangles and a fixed compute vector. A [signed two-guest diagnostic](GUEST_HANDOFF.md) exercised one CPU draw, a denied second draw after revocation, and retirement of both mappings. The ordinary service package was separately built and verified. WHP and nested KVM also ran the same signed private CPU reference image, including a bounded typed integer program and independent result vector. These results cover a subset of the acceptance rows above.

A hosted CPU run can establish deterministic memory effects for tested inputs. A live guest run must identify the admitted service image and exercise its actual transport. Label nested KVM separately from a physical KVM host. WHP/KVM do not protect from their host. QEMU, software backbuffers and virtual output do not establish physical scanout, firmware/GSP behavior, IOMMU invalidation, Braille hardware, shader safety or performance parity. Complete VirtualGPU conformance precedes native Blackwell. Record exact physical board, firmware, driver and exercised DMA teardown before a native physical claim. [Driver bring-up](../DRIVER_BRINGUP.md)

### Decisions before interface freeze

| Decision | Resolution gate |
| --- | --- |
| Wire layout and resource ceilings | Prototype bounded control/submission/event codecs, negotiate mandatory schema generation, benchmark amortized submission and rejection under load on WHP/KVM. Keep queue layout and authenticated bytes independent of Rust layout. |
| Synchronization, backpressure and crash ambiguity | Demonstrate cross-queue progress, bounded completion retention, no duplicate replay and no early reuse under cancellation, service restart and timeline exhaustion. |
| Pixel/alpha precision, color spaces and scale | Agree on rounding, transparent texels, edge vectors and tolerances against a CPU oracle. Verify composition on fractional-scale outputs. |
| Surface commit extensions | Decide how a versioned coordinator associates semantic revision, image-ready point and release with the existing surface protocol. Current v1 carries none of these new fields. |
| Safe IR, ray precision and compute limits | Establish compiler evidence for effects, races, bounds, address spaces and cost. Keep the first fixed kernels distinct from general programmable admission. |
| Service isolation and recovery | Establish exact graph of service identities and projected rights. Exercise two clients, backend change, monitor-off prompts and fresh generations without native fallback. |

The application platform contains both an older statement that the surface transport does not exist and a narrower account of fixed-frame transport fixtures. Use the fixtures as evidence for that slice only. The GPU architecture requests a stable object ABI. Stability here is a target for versioned protocols after validation, including disabled-user testing. The current Rust names and proposed records do not freeze that ABI.

### Engineering and patent review

| Constitution measure | Design assessment |
| --- | --- |
| Complexity impact | HIGH. Object, graph and image validation, compute/ray limits, queue recovery and conformance span service boundaries. Stage them by profile. |
| TCB impact | LOW for CPU arithmetic. Trusted mediation and physical driver/IOMMU teardown require separate review. |
| New parser boundary | YES for the proposed versioned VirtualGPU graph and module records. Set explicit bounds and fuzz each decoder independently. |
| New authority model / new persistent state / external dependency | NO / NO / NO. Reuse existing capabilities, accounting and service admission. GPU objects and decisions are generation-scoped. |
| Failure isolated / existing-object reuse | PARTIAL / HIGH. Per-client limits contain ordinary failures. Device reset and broker loss can affect several domains. Reuse the existing memory, IPC, compositor and semantic models. |

Digital-rights review must exercise owner-selected providers and owner builds, scoped observation and readback, local recovery, equivalent third-party and assistive paths, and uniform secret redaction. Hostile-security review must exercise partial effects, concurrent revocation, stale cached graphs, malformed metadata and exhaustion. Obtain independent adversarial and human review before maturity. [Engineering Constitution](../../ENGINEERING_CONSTITUTION.md)

**Patent review: TRIGGERED** for implementing the general GPU service mechanisms, in particular authenticated graph submission, composition/presentation, shader admission and ray acceleration. Before each such implementation, compare actual mechanisms with claim limitations, verify material Canadian rights in CIPO and record coverage, status, applicable grants and remaining uncertainty. Pause unresolved mechanisms or document a design-around. The historical worldwide wording in GPU material predates Canada's current sole-mandatory-jurisdiction policy. Intentional expansion requires an explicit policy amendment and jurisdiction-specific review. This design records no clearance finding. [Patent policy](../../patents/README.md) · [Review log](../../patents/REVIEW_LOG.md)
