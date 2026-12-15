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
| Guest retirement | The retained backend's `retire_guest` issues `RetiredApplicationMicrovm` after its factory's `destroy` returns. KVM/WHPX projection owners consume it and compare the active endpoint in their `finish` methods. | The current `AdmittedApplicationGuestFactory::destroy` is a no-op, so this token does not confirm native guest destruction. `finish` returns `Result<()>`; it does not issue a typed, same-launch confirmation that projected descriptors, mappings, RAM, vCPUs and private backing are observably retired for Doors publication. [Doors lifecycle inventory](../../packages/doors/LIFECYCLE.md) and [result boundary](../WINE_APPLICATION_RESULT.md) keep this separate. |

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

## Failure retention before a release result

This is the maintainer handoff for a future backend owner, not an installed
cleanup API or a receipt. The [KVM runner](../../packages/tools/vmm/kvm-run/src/main.rs)
and [WHPX runner](../../packages/tools/vmm/whp-run/src/main.rs) each keep
`launcher`, `route`, `admission` and `projection` in their application
`*GuestOwner`. Before `finish`, the projection's `active` field still owns
the exact endpoint and `ActiveMicrovmProjectionPlan`. Today both outer
`*GuestOwner::finish(mut self)` methods consume that owner. Both
`*ApplicationProjection::finish` methods take `active` before descriptor
revocation, RAM release and vCPU release can fail. The
[projection plan](../../packages/system/kernel/src/microvm_projection.rs)
can yield the non-copy `MicrovmGuestRam` only through unsafe `retire`, whose
precondition is confirmed native guest and mapping/queue destruction. The
existing [RAM release](../../packages/system/kernel/src/component_memory.rs)
consumes that reservation even when the ledger refuses release.

The missing producer is the backend that owns the **actual** guest, not the
generic endpoint or a caller-supplied completion flag. In KVM,
`PreparedKvmGuest` holds `KvmBackend`; in WHPX, `PreparedWhpGuest` holds
`PreparedWhpPartition`. The current
[application factory](../../packages/system/kernel/src/application_microvm.rs)
returns success from `AdmittedApplicationGuestFactory::destroy` without
checking native destruction. KVM's ordinary `OwnedFd`, `KvmVcpu` and
`HostRegion` drops discard close/unmap results. WHPX's partition drop
discards unmap, virtual-processor deletion and partition deletion results.
Each backend has checked individual mapping-revocation operations, but
neither current application finish path supplies a complete checked native
teardown result. The
[KVM](../../packages/system/vmm/kvm/src/native/tests/checked_teardown.rs)
and [WHPX](../../packages/system/vmm/whp/src/native/tests/checked_teardown.rs)
checked-teardown fixtures model the required order with inert records; they
contain no native handles or owner authority.

A future owner-side cleanup transition must preserve these distinctions:

1. **Reported refusal or unknown completion:** keep the original guest,
   endpoint, route/admission custody, projection and all not-yet-confirmed
   backing together in a private stopped or quarantined owner state. Report
   the failed operation and what remains unconfirmed. Do not invoke unsafe
   projection retirement, publish a terminal result, release RAM or declare
   the backing reusable. An unknown KVM descriptor close must not be retried
   by its numeric descriptor, which may have been reused.
2. **Confirmed native release but refused ledger release:** retain the same
   original `MicrovmGuestRam`, capability, remaining descriptors and vCPU
   reservation under that owner. Only that owner may resolve the refusal and
   decide whether another checked release step is valid. The existing
   consuming RAM function cannot return this state on error; a separately
   reviewed retaining error result on that *same unsafe entry point* would
   avoid adding a second unsafe surface. It must preserve its native-teardown
   caller precondition and must not turn a refused release into a new grant.
3. **Externally verified release:** only the original backend owner can
   report a consuming same-launch completion after every native guest,
   mapping and queue operation has a checked outcome, private backing is
   retired, and the exact ledger descriptors, RAM and vCPUs are released.
   A successful `RetiredApplicationMicrovm`, `Result<()>`, copied endpoint
   or hosted fixture observation alone does not establish this state.

For a future separately authorized run, acceptance evidence must identify
the original backend owner and launch generation, the owned native resources
and exact release order, each backend operation's observed outcome, any
retained/quarantined resources after a refusal, and the ledger's matching
post-release state. KVM needs checked vCPU run unmapping, one-time descriptor
closure, VM retirement and private slot unmapping; WHPX needs checked VP
deletion, GPA unmapping, partition deletion and owned allocation release.
The evidence must show that uncertainty prevents result publication and
resource reuse, while a complete result belongs to that same launch. The
hosted models and synthetic retirement token cannot supply these observations.

## Reading hosted owner state during cleanup

The [application backend](../../packages/system/kernel/src/application_microvm.rs)
has three distinct observations. A failed route selection returns an
`IsolationApplicationRouteError` and leaves `active()` empty. A retained
endpoint with `active_guest(endpoint) == Err(Retiring)` means cleanup was
attempted but the same owner still holds the guest for retry; `active()`
alone also returns that endpoint and therefore is not an availability check.
After an ordinary successful `retire_guest`, the hosted owner returns a
`RetiredApplicationMicrovm` for the exact endpoint. Repeated read-only
observations do not attempt preparation or cleanup. The
`repeated_hosted_reads_do_not_advance_selection_or_cleanup` test checks both
the refused selection and retained-cleanup cases.

`ServiceSupervisor::status_authorized` separately reports a supervisor
cleanup ticket via `ServiceStatusSnapshot::cleanup_pending`. A cleared
ticket, an empty application `active()`, or a hosted retirement token does
not attest that KVM/WHPX projections, private backing, translations, or
devices were released. The installed owner must provide that same-launch
release observation before an operator can treat the resources as reusable
or publish a Doors terminal result.

An operator with exact service READ authority can interpret the normal
supervisor sequence as follows. There is no status snapshot before a service
is registered; a copied service ID does not grant a query. Registration starts
at `Running` with `cleanup_pending == false`, which does not establish that a
task was dispatched. An ordinary `exit_current` changes that same service to
`Exited` with `cleanup_pending == true`. Successful `complete_cleanup` clears
the ticket, leaving `Exited` with `cleanup_pending == false`; repeated reads
leave these states unchanged. The last observation confirms only the
supervisor's eraser callback completed. It is neither the original owner's
reservation-return receipt nor proof of backing or translation retirement.
The hosted `normal_exit_status_tracks_supervisor_cleanup_without_proving_backing_release`
test covers those caller-visible reads; no installed Config status consumer
currently calls `status_authorized`.

Config's existing `ServiceStateAuthorizer::query_state` and
`dispatch_supervision_query_envelope` carry only `ServiceState` into a
`SupervisionResponse`; the successful reply's `detail` is zero. Both pending
and cleared supervisor cleanup therefore appear as `Exited` there. A rejected
query also carries `Exited`, but with `ResponseStatus::Rejected`, so a caller
must check the response status first. The query envelope cannot present the
cleanup ticket or an original-owner release receipt. Exposing the former
would require a current supervisor-backed, exact-READ Config adapter; the
latter still requires the separate backing owner.
