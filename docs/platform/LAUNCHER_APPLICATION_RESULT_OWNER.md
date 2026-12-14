# Launcher ownership boundary for a Doors application result

Source review on signed `a1563dad98f85e27e0406dad381ab0d1d39d1076`.
This is an owner handoff inventory, not an installed-result receipt or a new
console/exit ABI. Doors owns its command-line and hosted collector work.

## What exists

| Evidence | Current owner and check | Limit |
| --- | --- | --- |
| Full Windows exit value | The [Doors hosted console model](../../packages/doors/core/src/lib.rs) retains `ExitProcess(u32)`; its [fixture](../../packages/doors/core/fixtures/replay_x64_calls.rs) records `GuestResultEvent::Exit(u32)`. The [collector](../../packages/doors/result/src/lib.rs) checks the active route, exact `ApplicationMicrovmEndpoint`, sequence and output budget, then requires closed ingress and `RetiredApplicationMicrovm` before returning the full value. [Controls](../../packages/doors/result/src/tests.rs) cover stale or sibling endpoints, missing or duplicate termination, and wrong retirement. | These are hosted, value-level and synthetic admission controls. The fixture's `AdmittedApplicationGuestFactory<()>` does not own a native guest or attest live ingress. |
| Current application endpoint | [`PreparedMicrovmApplicationBackend`](../../packages/system/kernel/src/application_microvm.rs) retains the guest with an `ApplicationMicrovmEndpoint` containing an owner-issued launch generation and the complete `IsolationApplicationSpec`. The spec contains application identity and artifact digest, application/system/policy generations, domain and placement. [`RoutedIsolationApplication::is_live_in`](../../packages/system/kernel/src/isolation.rs) rechecks the current admission slot and its generation. | A copied endpoint or spec is descriptive; the retained backend, route and admission table are the owner state. Neither value authenticates a terminal payload alone. |
| KVM and WHPX launch | The [KVM runner](../../packages/tools/vmm/kvm-run/src/main.rs) retains `KvmGuestOwner::Application { launcher, route, admission, projection }`; the [WHPX runner](../../packages/tools/vmm/whp-run/src/main.rs) retains the corresponding `WhpGuestOwner`. Both check staged application identity and activate the exact projection. | Both runners accept the signed-kernel application's I/O completion marker with value `1`, after ordered probe stages. The [kernel exit dispatcher](../../packages/system/bootloader/src/main.rs) emits that value after clearing its probe task. It contains no Windows `ExitProcess(u32)` result or console bytes. Neither runner constructs an `ApplicationResultCollector`. |
| Kernel message primitives | [`TaskRuntime::receive_ipc_envelope_bounded`](../../packages/system/kernel/src/task_runtime.rs) preserves a kernel-recorded sender, endpoint and sequence in `ReceivedMessage`; [`confirm_fixed_peer_receipt`](../../packages/system/kernel/src/fixed_peer.rs) retires an exact pending delivery under the owning binding. | No installed Doors adapter currently connects these primitives to this application launch, verifies the projected console/exit source, or converts an authenticated terminal delivery into `GuestResultEvent::Exit(u32)`. A payload or fixed marker cannot issue that authority. |
| Guest retirement | The retained backend's `retire_guest` issues `RetiredApplicationMicrovm` after guest destruction. KVM/WHPX projection owners consume it and compare the active endpoint in their `finish` methods. | `finish` returns `Result<()>`; it does not issue a typed, same-launch confirmation that projected descriptors, mappings, RAM, vCPUs and private backing are observably retired for Doors publication. [Doors lifecycle inventory](../../packages/doors/LIFECYCLE.md) and [result boundary](../WINE_APPLICATION_RESULT.md) keep this separate. |

## Required owner sequence

1. The installed application and projection owner must first bind the
   separately verified Doors image and application-only entry to one current
   system/policy generation, retained guest, admission slot and
   `ApplicationMicrovmEndpoint`. The existing console PE still lacks an
   installed immutable-byte loan to its application-specific parser.
2. While that exact route remains live, the owner of the projected Windows
   console/exit adapter must obtain the terminal `u32` from the actual guest
   operation. An ingress owner must authenticate the delivery against the
   current guest, endpoint, sender, sequence and generation using retained
   kernel/backend state. Only that owner may feed the bounded event to
   `ApplicationResultCollector::record`; the record must precede
   `close_ingress`. An untrusted value, copied endpoint, or probe marker `1`
   cannot stand in for this transition. There is no current installed issuer.
3. The route owner closes ingress and checks exact guest teardown. A distinct
   projection owner must then supply confirmed same-launch retirement of the
   projected resources and private backing. The collector's validated bytes
   and terminal value do not prove those resources were released. Missing or
   uncertain retirement keeps publication and reuse unavailable.

The first missing producer for the terminal result is the **actual
application-only console/exit projection owner** at the KVM/WHPX retained
`*GuestOwner::Application` path (or a future native owner of equivalent
scope). The existing runners' marker check is not that producer. The
retirement producer is separate: the same active projection owner must
confirm release through a typed, consuming owner completion rather than a
copied receipt or a bare successful return. Native backing custody, DMA and
translation retirement remain independent Launcher gates.

Static coverage for this inventory is the [Doors result tests](../../packages/doors/result/src/tests.rs),
[hosted x64 replay](../../packages/doors/core/fixtures/replay_x64_calls.rs),
[kernel application lifecycle tests](../../packages/system/kernel/src/application_microvm.rs),
and the [projection retirement reference](../../packages/system/kernel/src/microvm_projection/tests/retirement_reference.rs).
None executes the missing installed adapter or establishes native custody.
