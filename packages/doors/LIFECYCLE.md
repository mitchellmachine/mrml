# Doors application ingress and retirement

Source inventory on signed main `bc07dcf84c51ca807b8b1ce585fa04926b30baee`.
The first live target is the original no-CRT PE with
`GetStdHandle`, `WriteFile`, and `ExitProcess`. The hosted replay checks
the exact 25-byte stdout and the unsigned 32-bit exit value. The Windows
reference run returned 37. The replay also checks `0x01020325` as a
full-width synthetic control.
[Fixture and backend evidence](../../docs/WINE_CONSOLE_CHECKPOINT.md) ·
[Hosted replay](core/fixtures/replay_x64_calls.rs#L602)

## Shared evidence and missing transitions

| Boundary | Existing producer and consumer | Required for the no-CRT sample |
| --- | --- | --- |
| Measured application | The hosted package verifier returns `VerifiedExecutable` through `SignedArtifact::verify_executable`. `bind_verified_application_image` verifies the artifact kind, version and digest against the selected `SystemGenerationView` and yields `VerifiedApplicationImage`, which can derive an `IsolationApplicationSpec`. | The executable verifier invokes ordinary `PeImage` parsing, which refuses the original console PE's imports. The [installed application byte handoff](#installed-application-byte-handoff) is still required before this sample can enter backend preparation. [Package verification](../libraries/vmm-task-package/src/lib.rs#L168) · [Executable parsing](../system/kernel/src/artifact.rs#L181) · [Generation binding](../system/kernel/src/application_artifact.rs#L64) · [Doors PE profile](pe/src/lib.rs#L59) |
| Entry, stack and active launch | The runners retain an `ApplicationLaunch` with the staged image, entry, stack, and table arena. `ApplicationMicrovmFactory::prepare` transfers the prepared guest to a backend that assigns an `ApplicationMicrovmEndpoint`. `matches_application` compares the routed spec, staged version and digest before `activate_data_plane` consumes the prepared plan. | The owner must observe installation for the exact endpoint and projection, including entry and stack permissions and the Windows x64 entry frame. `ApplicationLaunchPlan` records the proposed ranges and budget, and the fixture's 40-byte entry prefix uses a placeholder return slot. [Factory and endpoint](../system/kernel/src/application_microvm.rs#L11) · [Host staging identity](../system/kernel/src/microvm_projection.rs#L143) · [Projection activation](../system/kernel/src/microvm_projection.rs#L287) · [Offline launch plan](result/src/launch_plan.rs#L24) · [Entry-prefix control](core/fixtures/replay_x64_calls.rs#L151) |
| Console and exit ingress | `TaskRuntime::receive_ipc_envelope_bounded` returns a `ReceivedMessage` with kernel-recorded sender, endpoint, and sequence. `confirm_fixed_peer_receipt` acknowledges one pending delivery for the installed binding. `ApplicationResultCollector::record` checks the supplied source endpoint, live route, event order, and byte budget. | The collector expects authenticated source metadata from the adapter. The backend owner must link the inbound delivery to the live guest, exact console/exit projection, and current endpoint, then supply only the bounded event and sequence. The existing application probe accepts a fixed completion marker. It carries neither console bytes nor the Windows exit value. [Kernel envelope](../system/kernel/src/task_runtime.rs#L2337) · [Fixed-peer receipt](../system/kernel/src/fixed_peer.rs#L277) · [Doors collector](result/src/lib.rs#L120) |
| Same-run retirement | After admission closure, `PreparedMicrovmApplicationBackend::retire_guest` checks the retained endpoint, calls `destroy`, drops that guest, and issues `RetiredApplicationMicrovm`. The offline collector borrows the receipt and compares its endpoint once after closing ingress. The hosted projection owners consume the receipt and compare it with their own active launch before releasing ledger resources. | The result needs owner-observed cleanup for the same endpoint and projection incarnation. `ActiveMicrovmProjectionPlan::retire` takes destruction of the native guest, mappings and queues as a precondition. The hosted finish paths currently return `Result<()>`. Neither supplies a typed confirmation of observed native release to a Doors publisher. [Guest receipt](../system/kernel/src/application_microvm.rs#L87) · [Guest destruction](../system/kernel/src/application_microvm.rs#L227) · [Projection retirement](../system/kernel/src/microvm_projection.rs#L318) · [Offline result](result/src/lib.rs#L198) |

## Installed application byte handoff

`VerifiedApplicationImage` records the canonical system generation,
application version, and artifact digest. Deployment starts runtime
assignment with an inspection capability and the activated release.
`PreparedRuntimeAssignment::seal` rechecks both before returning an
inventory. These checks establish artifact identity and release freshness.
On this revision, no installed Deployment or Config owner lends those
verified application bytes and their current generation to
`ConsolePePlan::from_bytes`. That call currently appears only in Doors
fixtures and tests. Config's existing private image staging takes a
`VerifiedExecutable` and inherits the ordinary `PeImage` import refusal.
[Artifact identity](../system/kernel/src/application_artifact.rs#L22) ·
[Deployment assignment](../services/deployment/src/lib.rs#L428) ·
[Freshness check](../services/deployment/src/lib.rs#L57) ·
[Config staging](../services/config/src/config/mixed_pair.rs#L23) ·
[Ordinary import refusal](../system/kernel/src/pe.rs#L194)

The checklist remains open for the first no-CRT launch.

- [ ] The installed application owner retains the exact immutable payload
  from a signed `ApplicationImage` envelope for the selected package,
  verified under its authorized application signing root. The supervisor
  `ServiceImage` fails the application-kind check.
  [Artifact-kind check](../system/kernel/src/artifact.rs#L168) ·
  [Boot service kind](../system/kernel/src/boot_service.rs#L57)
- [ ] The same owner binds the verified artifact to the authenticated
  canonical generation and rechecks the current activated release and
  assignment while it still owns the byte selection. A copy of
  `ActivatedSystemRelease` supplies identity metadata only.
  [Generation binding](../system/kernel/src/application_artifact.rs#L64) ·
  [Activation identity](../libraries/package-format/src/activation.rs#L73)
- [ ] Within that verified selection, the owner lends the exact payload
  bytes to `ConsolePePlan::from_bytes`. The resulting plan describes the
  three imports and conveys no launch, mapping, or transport authority.
  [Bounded PE inspection](pe/src/lib.rs#L51)

## Existing probe evidence

The signed-kernel `application-probe` path re-verifies the application
artifact, reconstructs `ApplicationAddressSpace`, verifies installed
guest page-table mappings, and starts a guest-local `ApplicationTask`.
On exit it checks the scheduler-owned task and active page-table root,
terminates that task, clears the retained slot, and emits the fixed marker.
That task owner issues no host projection receipt and does not implement
the Windows x64 console calls.
[Guest verification and entry](../system/bootloader/src/main.rs#L5262) ·
[Mapping checks](../system/bootloader/src/application_task.rs#L16) ·
[Guest exit boundary](../system/bootloader/src/main.rs#L1359)

Existing [Storage reads](../services/storage/src/filesystem_open/application_read.rs)
and [Graphics compute](../services/graphics/src/compute_endpoint.rs) show
the service-side handoff. The caller supplies the source endpoint
separately from request bytes, and the service checks its retained route.

## Backend owner handoffs

| Backend | Where the existing probe records its evidence | Next owner-bound dependency |
| --- | --- | --- |
| KVM | `PreparedKvmGuest::attach_application_boot_resources` checks the signed envelope, measured layout and entry, installs private backing, and retains `staged_application`. The runner binds it to the exact active endpoint. It checks the fixed signed-kernel exit marker and later calls `KvmGuestOwner::finish`, which passes guest retirement to `KvmApplicationProjection::finish` for descriptor, RAM and vCPU ledger release. [Storage and entry staging](../system/vmm/kvm/src/native/launch.rs#L570) · [Retained launch](../tools/vmm/kvm-run/src/main.rs#L3836) · [Exit marker](../tools/vmm/kvm-run/src/main.rs#L4136) · [Retirement](../tools/vmm/kvm-run/src/main.rs#L871) | Give `KvmGuestOwner` a consuming completion from the native KVM owner for the retained launch. Require verified worker return or a never-lent owner, exclusive private-slot custody and observed release. A failed join can leave the secondary vCPU absent while the mapping is marked poisoned. Keep that case incomplete. [Worker ownership](../system/vmm/kvm/src/native.rs#L2115) · [Failed join](../system/vmm/kvm/src/native.rs#L2217) · [Teardown reference](../system/vmm/kvm/CHECKED_TEARDOWN.md) |
| WHPX | `PreparedWhpGuest::attach_application_boot_resources` checks the signed envelope and exact entry, stages the GPA ranges, seals the ordinary PE, and retains `staged_application`. The runner binds it to the endpoint, checks the fixed marker and untouched diagnostic framebuffer, then invokes `WhpGuestOwner::finish` and `WhpApplicationProjection::finish`. [Staging](../system/vmm/whp/src/native/launch.rs#L768) · [Retained launch](../tools/vmm/whp-run/src/main.rs#L3529) · [Exit and finish](../tools/vmm/whp-run/src/main.rs#L3886) · [Projection release](../tools/vmm/whp-run/src/main.rs#L260) | Give `WhpGuestOwner` a consuming completion from the `PreparedWhpPartition` owner for the retained launch. Require returned worker and cancellation views, exact installed GPA subranges, and confirmed VP, mapping, partition and owned-backing release. Unconfirmed subranges stay with their owner. [Partition destructor](../system/vmm/whp/src/native.rs#L1536) · [Teardown reference](../system/vmm/whp/CHECKED_TEARDOWN.md) |
| Gigakernel | The native VMX probe owns diagnostic VMCS and EPT resources and records a `VmExitSnapshot`. Its signed payload preparation selects kernel or service artifacts. `NativeApplicationBackend` owns a `NativeApplicationEndpoint` for a native task and refuses MicroVM placement. The guest-local probe `ApplicationTask` also produces no host launch endpoint. [Native diagnostic owner](../system/bootloader/src/vmx_probe.rs#L490) · [Signed payload kinds](../system/bootloader/src/vmx_kernel_guest.rs#L528) · [Native-process placement](../system/kernel/src/application_lifecycle.rs#L169) | Add an application-specific `ApplicationMicrovmFactory` owner above the native VMX/EPT primitives. This owner needs to bind the measured Doors preparation and installed entry, stack and console/exit projection to `ApplicationMicrovmEndpoint` and retain that identity through checked teardown. The diagnostic and native-process owners do not supply this handoff. [Factory contract](../system/kernel/src/application_microvm.rs#L11) · [VMX exit and shutdown primitives](../system/kernel/src/arch/x86_64/vmx.rs#L1582) |

## Existing offline coverage

The byte replay stages records using the synthetic endpoint and
`AdmittedApplicationGuestFactory<()>`, then closes the route and validates
against the exact guest receipt. The result tests already cover a sibling
receipt, a stale launch, an open route, a missing terminal record,
duplicate terminal records, and output limits. The kernel's private
retirement reference covers incomplete release, outstanding accounting,
and a sibling projection. Those tests leave the missing live transition
with the owner that can observe it. Comparing the public guest receipt
again would add no evidence about native resource release.
[Hosted receipt replay](core/fixtures/replay_x64_calls.rs#L465) ·
[Collector tests](result/src/tests.rs#L239) ·
[Private retirement reference](../system/kernel/src/microvm_projection/tests/retirement_reference.rs#L146)
