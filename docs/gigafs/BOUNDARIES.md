# Who owns a GigaFS operation?

[Design index](README.md) · **PLANNED**. The observations below are from
public MRML commit `d0cb41f25e7b2dd0c216d9d31c66438da907e68b`. Links point
to the corresponding repository paths. The last column is proposed work.

## Evidence and division of responsibility

| Owner | Evidence at this revision | GigaFS contract still needed |
| --- | --- | --- |
| Gigakernel and VMM | [Capability space](../../packages/system/kernel/src/capability.rs) checks rights and exact objects. [Projection](../../packages/system/kernel/src/microvm_projection.rs) names `FilePortal` as a projection kind. | Keep isolation, IPC sender identity, transfers, mapping lifetimes and teardown here. A projection kind cannot serve a file or interpret an ACE. |
| Launcher and supervisor | [Application factory and endpoint](../../packages/system/kernel/src/application_microvm.rs), [handoff](../../packages/system/kernel/src/handoff.rs) and [Doors lifecycle](../../packages/doors/LIFECYCLE.md) separate measured image, admitted instance and projection lifetime. | Bind one authorized export to the exact active guest and route. The launch spec, manifest and image digest grant zero filesystem rights. |
| Storage | [Service](../../packages/services/storage/src/lib.rs), [authority](../../packages/services/storage/src/authority.rs) and [open broker](../../packages/services/storage/src/filesystem_open.rs) own stable objects, generational handles, attenuation and active opens. | Keep one policy and transaction owner. Bind export policy, security metadata and namespace decisions to its existing objects. |
| Filesystem provider | [Generation 3 protocol](../../packages/interfaces/org.mrml.interface.storage.filesystem/src/lib.rs) has probe, mount, lookup, open and I/O records. [Provider launch](../../packages/services/storage/src/filesystem_provider_launch.rs) and [supervised mount](../../packages/services/storage/src/supervised_mount.rs) bind a provider and directory parent. | Resolve an isolated GigaFS provider through the module registry. A ready record identifies a candidate. Storage must check the actual endpoint and receipt. A request type alone proves no backend behavior. |
| Block service and transport | [BlockService](../../packages/services/storage/src/block_service.rs), [dispatch](../../packages/services/storage/src/block_protocol.rs) and [block provider](../../packages/interfaces/org.mrml.interface.storage.block-provider/src/lib.rs) separate device registration, principal-bound sessions and transport. | Require exact media identity, bounded ranges, ordered durability and capability withdrawal. Withhold writable mounts from unqualified backends. |
| Doors Windows | [Core](../../packages/doors/core/src/lib.rs), [PE planning](../../packages/doors/pe/src/launch.rs) and [result plan](../../packages/doors/result/src/launch_plan.rs) cover selected hosted console and launch semantics. | Translate Windows names, handles, token requests, sharing and errors in the guest ABI. Neither a console fixture nor a PE plan implements Windows filesystem authorization. |
| Doors Linux | [Doors roadmap](../../packages/doors/README.md) and [guest architecture](../WINE_MICROVM.md) plan a separate ELF loader and userspace syscall layer. | Translate descriptors, credentials and syscall results there. A Linux host build or KVM backend supplies no guest DAC or SELinux policy enforcement. |

The [private read contract](../storage/APPLICATION_FILE_READ.md) already
has a useful narrow seam. [Preparation](../../packages/services/storage/src/filesystem_open/application_read.rs)
requires `READ` and `DELEGATE` on one active open. [Protocol binding](../../packages/services/storage/src/filesystem_open/read_protocol.rs)
uses temporary names and at most 65,536 bytes of private staging. The
[recipient tests](../../packages/services/storage/src/filesystem_open/application_read_tests.rs)
cover revocation on resident reads. [Mount tests](../../packages/services/storage/src/supervised_mount_tests.rs)
cover parent rechecks and withdrawal. Native guest delivery, general
writeback and GigaFS policy integration remain separate evidence gates.

## Proposed call path

1. **Mount.** The owner delegates a specific mount operation at a directory
   handle. Storage pins that parent, volume, intended subtree, read/write
   ceiling, admitted provider and exact block association. Record the stable
   device, controller and media generations plus session owner. Reject a
   second writer, mismatched geometry, duplicate volume identity, or a
   backing range shared with another writable session. A device path or
   filesystem label never selects authority. Format, check, repair, image
   creation and erasure need separate decisions under [Deployment](../DEPLOYMENT.md).
2. **Export.** Require a separate grant specifying a subset of mount rights,
   recipient, application incarnation, projection, namespace root, profile,
   identity map, policy revision, quota and expiry. The supervisor binds
   custody of the opened object to that endpoint. Storage authenticates the
   caller through IPC and checks the original grant on each use. Guest
   handles are local references. No guest chooses a host principal, token,
   label, device session or raw address.
3. **Resolve.** Use a Storage-owned virtual filesystem (VFS) view rooted at
   that capability. Require search and lookup on every component, then open
   the selected child. Use [StorageName](../../packages/services/storage/src/format.rs)
   for native components with exact byte equality. Refuse ambiguous case
   folding, invalid encodings, traversal above the root, aliases or implicit
   mount crossings. A future Doors projection must prove round-trip naming
   and collision handling before admitting more names.
4. **Operate.** Carry bounded typed requests through the existing interfaces.
   Extend them by explicit version negotiation if necessary. Storage checks
   handle owner, kind, rights and generations, then applies the
   [authorization contract](AUTHORIZATION.md). The isolated provider parses
   bounded medium records and proposes changes. Storage validates object
   bindings, ranges and publication. Restrict provider access to authorized
   staging and reads. Reserve root replacement to the transaction owner.
   Do not give a parser a general device credential.
5. **Deliver or publish.** Recheck the same live association before exposing
   private output, including cache hits, or committing the
   [transaction](STORAGE.md). Bind replies to a request sequence and
   recipient. Reject duplicate mutations unless the owner can return an
   existing authenticated outcome for that exact request.

## Withdrawal and administration

Freeze intake before changing a mount, mapping, policy, provider, key domain
or endpoint. Fence the publication decision, invalidate dependent handles,
derived exports, queued replies and cached decisions, then drain or cancel
work. Coordinate revocation of shared memory, mappings, pins, DMA and device
queues with their owners. Release the projection only after verified
teardown. An uncertain completion fences the session for recovery. New
admission needs fresh grants. No revoke can retract already delivered bytes.

Keep ordinary providers in admitted microVMs under [isolation placement](../ISOLATION_PLACEMENT.md).
An unavailable route is unavailable on native Gigakernel, WHP and KVM.
Hosted VMMs cannot protect secrets from their hosts. Keep administrative
delegation narrow, expiring, auditable and revocable. Separate inspection,
policy edit, export, recovery and key use. No global administrator bit.
Use the same redacted semantic preview and decision via keyboard, Braille,
speech and visual clients under [Accessibility](../ACCESSIBILITY.md).
