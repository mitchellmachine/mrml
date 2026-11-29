# Service, objects and authority

**PLANNED.** The graphics service resolves a request such as “render into this image” against the caller's projected capabilities. The same graph has the same memory effects on a CPU and a GPU. Choice of backend can change timing and supported features.

| Participant | Responsibility and limit |
| --- | --- |
| Owner policy and supervisor | Admit the service and clients in distinct supervised microVMs. Select permitted providers, commitments and restart policy. Missing placement or projection makes the dependent workload unavailable. |
| Graphics service microVM | Broker domains, reserve pools, validate and bind queues and graphs. Select a CPU backend using private RAM or delegate scoped execution to a virtual or native driver endpoint. A crashed instance loses its generation. |
| VMM and Gigakernel | Enforce existing capability, IPC, memory projection, isolation and invalidation mechanisms. Keep policy, IR parsing, scheduling choices and ordinary driver work in services. |
| Driver microVM | Lower validated work using only the exact device, firmware, interrupt, reset, memory and IOMMU capabilities granted to it. Physical execution additionally requires verified DMA isolation and teardown. |
| Trusted compositor | Own surfaces, secure identity, ordering, trusted prompts and final output. Rendering into an image never confers raw scanout. |

### Admission and steady-state work

1. A client calls the broker through a capability. It requests a profile, specific operations and budgets. The result is the intersection of owner policy, parent authority, available backend features and reservable resources. Discovery is scoped to this projection. A reported feature, signature or package name cannot grant it.
2. Reserve domain memory and work limits before publication. Establish the address space, immutable queue identities, disjoint ranges and directions, object-table namespace, service/device/policy generations and authenticated session. Return only projected endpoints. Abort partial construction and release verified reservations.
3. Use bounded CONTROL requests for object creation, projection and retirement. SUBMISSION references sealed graphs and previously admitted resources. COMPLETION returns the exact ticket disposition. EVENT reports scoped loss or pressure. Rings carry authenticated direction, generation and sequence. Use bounded slots, backpressure and an owned snapshot of each record. Limit outstanding work and completion storage together.
4. At use, resolve the slot through the bound table, recheck all live rights, types, ranges, generations and remaining quotas, then hold the reservation through execution. An attacker changing shared bytes after validation cannot change the executed snapshot. Reject unsupported mandatory features and duplicate, out-of-order or wrong-direction records. Queue data cannot choose a policy, backend, peer, alternate domain or host address.

A known rejection has no execution effects. Once accepted, an interrupted operation can have partial or unknown effects. Return a terminal loss/unknown outcome, invalidate affected results, and require independent reconstruction before use. Query a retained, scoped ticket when possible. Never resubmit a possibly executed mutation automatically. A full ring yields backpressure before acceptance.

### Object model

Handles below are opaque, typed and local to the holder. Service/slot and device generations, ancestry, lifetime, rights, range and accounting live in trusted state. A supplied object ID is only a lookup candidate. Reuse requires complete teardown and a fresh generation. Exhausted generation counters retire the slot.

| Object | Authority checked at the operation |
| --- | --- |
| `GpuDomain`, render device, GPU address space | Separate graphics, transfer, compute, matrix and ray rights. Each domain has bounded queues, resident work and execution time, and an isolated GPU address space. Device selection never delegates display configuration. |
| `MemoryPool`, buffer, image and tensor | Allocation commits exact backing and metadata to a pool. Child budgets, including outstanding reservations, fit the parent. Typed usage, read/write, mapping, view creation, sharing, pinning and DMA are separate. |
| Mapping or shared view | Bind object generation, address space, direction, bounded range/subresource and lifetime. Narrowly revoke one view without revoking independent siblings. Enforce alias exclusion across all views of the same backing. |
| Module, pipeline and command graph | Immutable, versioned dependencies. Admission couples compiler-derived requirements to typed bindings, permitted stages, ownership and device features. Cached validation cannot keep revoked inputs alive for new execution. |
| Queue, submission and timeline | A submit right covers one admitted queue. A ticket identifies its accepted work. A wait right permits observation of an exact point. Only the authorized producer can advance its timeline. |
| Surface, presentation view and display output | Bind a render attachment to an exact surface. A present-only view permits compositor consumption. Screen capture, surface content reads, display configuration and semantic inspection each require separate authority. |

Charge both backing and bounded metadata, including pinned staging, graph nodes, in-flight references, queue pages and guest mappings. Reserve before mutation and refund after safe teardown. Device-local allocation does not authorize system RAM commitment. Transfer-to-readable staging must have source content access. A write-only or present-only resource cannot launder pixels through copy, sampling, mapping or compute. Readback of protected surface content always checks the surface policy.

### Close, revocation and loss

Closing a handle releases its reference. Explicit revocation or expiry cuts authority for the affected lineage, including already sealed graphs. Stop submissions, block new mappings, terminate or drain in-flight use with a bounded deadline, invalidate cached decisions, descendants, queues, mappings, peer views and device translations. Quarantine backing, tickets and device state until no stale writer, DMA transaction or reader can reach them. Reuse requires confirmed teardown and appropriate clearing. Domain-local cleanup preserves unrelated domains unless physical reset necessarily loses the shared device. Report its full affected scope.

The kernel's existing one-use binding supplies an identity/layout and authentication foundation for the mediated queues. The general graphics broker and this lifecycle remain design work. [VirtualGPU](../VIRTUAL_GPU.md) · [Memory resource model](../../memory/MEMORY_RESOURCE_MODEL.md) · [Placement](../../ISOLATION_PLACEMENT.md) · [Security](../../SECURITY.md)
