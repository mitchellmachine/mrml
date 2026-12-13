# Doors application ingress and retirement

Inventory of signed main `27f91e9c805fb45955bdc3ed557df585c8f21902`.
Live Doors output requires both authenticated ingress and retirement of
the same application guest and its complete console/exit projection.

## Existing owners

| Owner | Evidence available on this revision |
| --- | --- |
| [Generic application lifecycle](../system/kernel/src/application_microvm.rs) | `PreparedMicrovmApplicationBackend::retire_guest` compares the complete `ApplicationMicrovmEndpoint` and returns `RetiredApplicationMicrovm` after the factory's destroy operation succeeds and the retained guest is dropped. The receipt covers that guest. |
| [Generic projection plan](../system/kernel/src/microvm_projection.rs) | `ActiveMicrovmProjectionPlan::retire` requires the caller to have confirmed destruction of the guest and its live mappings and queues. It returns RAM, vCPU reservation and descriptors for the owner to retire. `MicrovmProjectionIdentity` identifies the domain, system and policy generations. The identity itself carries no retirement evidence. |
| [KVM projection owner](../tools/vmm/kvm-run/src/main.rs) and [WHP projection owner](../tools/vmm/whp-run/src/main.rs) | Their application owners retain the live route and projection. They retire admission, obtain the typed guest receipt, and pass it to `KvmApplicationProjection::finish` or `WhpApplicationProjection::finish`. Each checks the retained endpoint, then revokes the projected leaves and releases RAM and vCPUs. Each consumes the guest receipt and returns `Result<()>`. |
| [Native Gigakernel VMX](../system/kernel/src/arch/x86_64/vmx.rs) | VMX/EPT supplies execution and memory mechanisms. A Doors application factory and the endpoint-bound result ingress and projection teardown still need a native owner. |
| [Shared-page owner](../system/kernel/src/component_memory.rs) | `MicrovmPeerPageRetirement` identifies the exact ledger object and mapping pair. Its consumers can use it for that shared page. The application projection also owns other resources. |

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
