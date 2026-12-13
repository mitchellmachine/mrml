# Doors application ingress and retirement

Inventory of signed main `06fbd0f6d773903b738ed204bc46eb341d3a864a`.
Live Doors output requires both authenticated ingress and retirement of
the same application guest and its complete console/exit projection.

## Existing owners

| Owner | Evidence available on this revision |
| --- | --- |
| [Generic application lifecycle](../system/kernel/src/application_microvm.rs) | `PreparedMicrovmApplicationBackend::retire_guest` checks the complete `ApplicationMicrovmEndpoint` and issues `RetiredApplicationMicrovm` after factory destruction succeeds and the retained guest drops. Both hosted runners use `AdmittedApplicationGuestFactory`. Its `destroy` returns `Ok(())` and leaves native cleanup to the backend destructors. |
| [Generic projection plan](../system/kernel/src/microvm_projection.rs) | `ActiveMicrovmProjectionPlan::retire` takes confirmed guest, mapping and queue destruction as a caller precondition. It returns RAM, the vCPU reservation and descriptors for release. `MicrovmProjectionIdentity` records domain, system and policy generations. An exact launch also needs the endpoint's launch generation and the projection owner's retained incarnation. |
| [KVM guest and projection owners](../tools/vmm/kvm-run/src/main.rs) | `KvmGuestOwner::finish` retires admission and passes the guest receipt into `KvmApplicationProjection::finish`. Projection finish checks the retained launch, takes the active plan, revokes leaves and releases RAM and vCPUs. The caller receives `Result<()>`. Checked native completion still needs worker return, exclusive resource custody and observed release. [KVM teardown reference](../system/vmm/kvm/CHECKED_TEARDOWN.md) |
| [WHP guest and projection owners](../tools/vmm/whp-run/src/main.rs) | `WhpGuestOwner::finish` retires admission and passes the guest receipt into `WhpApplicationProjection::finish`. Projection finish checks the retained launch and releases the ledger entries, returning `Result<()>`. Checked native completion still needs worker return, exact installed GPA range accounting and observed partition and backing release. [WHPX teardown reference](../system/vmm/whp/CHECKED_TEARDOWN.md) |
| [Native Gigakernel VMX](../system/kernel/src/arch/x86_64/vmx.rs) | `NativeVmx` and `VmxController` supply VMX mechanisms. The native path still needs a Doors application owner bound to `ApplicationMicrovmEndpoint` that can confirm release of the exact launch's VMX/EPT resources and console/exit projection. |
| [Shared-page owner](../system/kernel/src/component_memory.rs) | `MicrovmPeerPageRetirement` identifies the exact ledger object and mapping pair. Its consumers can use it for that shared page. The application projection also owns other resources. |

## Publication boundary

The [Doors collector](result/src/lib.rs) can validate bounded stdout and the
full unsigned Windows exit status after admission closure and a matching
guest receipt. Its `ValidatedApplicationResult` is an offline result. Live
publication remains incomplete until the projection owner confirms both
native cleanup and ledger release for the same endpoint and incarnation.
The guest receipt records the backend-held guest's retirement. A runner's
`Ok(())` reports success of its ledger cleanup path. The
[kernel retirement reference](../system/kernel/src/microvm_projection/tests/retirement_reference.rs)
exercises incomplete cleanup and mismatched receipts with an in-memory
ledger. Its completion type is private to that test.

## Ingress contract

[TaskRuntime](../system/kernel/src/task_runtime.rs) can receive a bounded
`ReceivedMessage` carrying kernel-authenticated sender, endpoint and
sequence. [Fixed-peer receipt confirmation](../system/kernel/src/fixed_peer.rs)
matches a consumed envelope to a pending delivery in the installed binding.
The Network regression on this revision exercises separate task generations
on that path. This authenticates the service delivery named by the binding.

[Storage application reads](../services/storage/src/filesystem_open/application_read.rs)
and [Graphics compute](../services/graphics/src/compute_endpoint.rs) show the
application-service handoff. The trusted caller supplies the source endpoint
separately from request bytes. The service checks its retained route and
live owner state and, for compute, the exact projected capability leaf.
These consumers rely on the caller to authenticate the source upstream.

The hosted KVM and WHP application probes check ordered signed-kernel
stages and a fixed CPL3 exit marker. A Doors producer still needs to bind
the record to the actual retained guest and exact console/exit projection
before passing separately authenticated source metadata plus bounded record
bytes to Doors. A raw VM exit or a sender value decoded from guest payload
cannot supply that binding.

## Factory handoff

The [Doors launch plan](result/src/launch_plan.rs) carries
`IsolationApplicationSpec`, an inspected address layout, proposed entry and
stack permissions, and an optional stdout budget. The measured artifact
and resource capabilities come from the host owner. The budget limits
staged bytes.

1. The [application launcher](../system/kernel/src/application_microvm.rs)
   calls `ApplicationMicrovmFactory::prepare(spec)` before it returns an
   `ApplicationMicrovmEndpoint`. In the current KVM and WHP paths, the
   owner verifies the package with `task_package::application_image` and
   constructs the measured [`ApplicationLaunch`](../system/kernel/src/handoff.rs).
   `bind_verified_application_image` matches that artifact to the
   `SystemGenerationView` used to derive the spec. The owner constructs
   the native guest outside the factory adapter.
   `AdmittedApplicationGuestFactory` consumes that already-built guest
   only for the exact expected spec. The public factory seam needs a
   Doors application owner that can supply equivalent measured input and
   private backing through an application-only loader.
2. The [projection owner](../system/kernel/src/microvm_projection.rs)
   supplies `MicrovmGuestRam` with its capability and a
   `VcpuReservationId` with the CPU budget capability to
   `admit_microvm_projection`. The owner also supplies the transport
   `MicrovmProjectionDescriptor` backed by a live `Capability` for the
   exact object, generation, and authorized rights. The hosted probes
   currently project an `InterfaceTransport` descriptor with `Rights::SIGNAL`
   for their probe. Doors needs its own authenticated console/exit
   binding and an owner-checked association with the installed mappings.
3. After the route returns, KVM and WHP check the retained guest's staged
   `ApplicationLaunch` using `MicrovmProjectionRequirements::matches_application`.
   They consume `MicrovmProjectionPlan` with `activate_data_plane` and
   retain the returned `ActiveMicrovmProjectionPlan` beside the exact
   endpoint. Doors also needs confirmation of the final image and stack
   access, entry, and transport association before the owner transfers
   control. The same owner must later observe native cleanup and ledger
   release for that endpoint and projection incarnation, in addition to
   consuming the matching `RetiredApplicationMicrovm`. The retirement
   check belongs with the backend owner that can observe those releases.

## Required shared handoff

1. The generic supervisor owns the admission, active guest, and one
   projection incarnation for the exact launch. The projection's owner
   retains its identity and generation. KVM, WHP, and the native adapter
   attach the same Doors guest protocol to that owner.
2. The ingress producer authenticates the endpoint and projection against
   their live entries and stages a bounded, ordered event in owner memory.
   Doors checks the console budget, sequence and full unsigned exit value
   without gaining access to the platform's handles or mappings.
3. The lifecycle owner closes intake, quiesces or cancels outstanding
   delivery, retires the exact guest, and completes revocation and resource
   release for that projection. Only the owner that observes those steps
   can mint a typed projection-retirement receipt. The receipt must bind
   the issuer, application endpoint and exact projection incarnation.
4. A future Doors publication entry point needs the matching guest and
   projection completions from that owner. A single owning value carrying
   both completions can preserve the current consumption of the guest
   receipt. An unmatched, missing, stale or consumed completion yields
   no result. Partial cleanup yields no receipt or publication.

Generic lifecycle and resource retirement stay under the kernel and VMM
owners. Doors consumes their proofs and implements Windows result
semantics. The current offline collector validates synthetic records
against the guest receipt. Live result publication and guest execution
remain pending on all three backends.
