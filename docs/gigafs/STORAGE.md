# Storage invariants and recovery

[Design index](README.md) · **PLANNED**. Extend the existing native
Storage service. Keep the [VFS and provider split](BOUNDARIES.md) even
in a single-writer prototype. This is a logical contract. Encoding and
profile admission remain open under [review](REVIEW.md).

## One object through many operations

- Reuse [VolumeId and StorageObjectId](../../packages/services/storage/src/identity.rs).
  The durable key combines a nonzero 16-byte volume ID and nonzero local
  number. Advance the [object ID allocator](../../packages/services/storage/src/object_id_allocator.rs)
  in the creation transaction. Never recycle a committed ID within the
  volume. Exhaustion stops creation. Never publish a provisional handle.
  A restored copy requires explicit admission as a distinct incarnation.
- Keep separate counters for committed root, object revision, security
  revision, handle slot, mount, policy, grant and device. Refuse wrap.
  Bind a directory entry to the exact child and expected revision. Rename
  changes the namespace while retaining object identity. Initially allow a
  single parent per object and forbid directory cycles.
- A committed object binds type, length, verified extents or directory
  entries, owner, complete [security record](AUTHORIZATION.md), accounting
  domain and required protection profile. Bind referenced records by exact
  identity, revision and digest, even if stored out of line. A missing
  security record is a validation failure. Native-only is an explicit type.
- Keep [canonical metadata](../../packages/services/storage/src/format.rs),
  [allocation index](../../packages/services/storage/src/allocation.rs),
  [directory](../../packages/services/storage/src/directory.rs) and
  [extent](../../packages/services/storage/src/extent.rs) validation.
  Check bounds before addition, multiplication, alignment or slicing.
  Every logical byte below EOF maps exactly once to verified data or an
  explicit zero hole. Reject gaps, overlaps, cycles, cross-volume pointers
  and references into reserved space. Initialize new bytes and tail padding.
  Verify complete padded images and [whole extents](../../packages/services/storage/src/file.rs)
  before returning even a subrange. A checksum detects corruption. Hostile
  media require [keyed authentication](PROTECTION.md).

## Space is reserved before any change

Use the volume block size for physical accounting and bytes for logical
accounting. All sums use checked arithmetic. Each physical block belongs
to exactly one of the following classes at an observation point.

| Class | Counting rule |
| --- | --- |
| Fixed | Headers, root slots and dedicated maintenance reserve excluded from user capacity |
| Live | Current data, metadata, security records, tags, key envelopes, allocation and quota records, including padding |
| Retained only | Blocks absent from live state but pinned by a valid fallback root, snapshot, open reader or migration |
| Reserved | Previously free blocks held for in-flight data, metadata, accounting, audit and publication |
| Quarantined | Unresolved allocations or bad ranges withheld from reuse |
| Free | Validated unreferenced blocks available for reservation |

The classes sum to the admitted geometry. A live block also pinned by an
old root counts once as live. Report pin counts separately. A failed live
block fences the volume until recovery resolves its ownership. Never mark
a reachable range free. Reclamation checks every retained graph and reader
before a separate committed allocator change. Reserve capacity for recovery
even when ordinary allocations fail.

Charge logical EOF including holes once per file to its dataset and
responsible principal. Charge actual rounded physical footprint, including
metadata and retained bytes, to a durable billing owner. Give common volume
overhead a bounded system account. Keep independent object-count and
metadata limits. Changes of billing owner need explicit consent and space
in the destination. A rename or UID change alone cannot transfer debt.
Forbid shared clone blocks until ownership and release rules are reviewed.

Reserve worst-case raw data, padding, authentication and all successor
metadata alongside the old generation. Check both logical and physical
limits at principal, dataset and volume scopes. Return quota exhaustion
for a limit and space exhaustion for insufficient allocatable blocks.
Convert reservations to actual charges atomically and release the balance.
For example, a 64 KiB file with a 48 KiB hole and 16 KiB of data stored in
two 4 KiB blocks costs 64 KiB logical and 8 KiB of payload allocation,
plus metadata and protection overhead. Replacing it must budget the new
blocks before crediting the old ones.

## Authorized publication

[StorageTransaction](../../packages/services/storage/src/transaction.rs)
already groups object, allocation and ID allocator participants.
[Copy-on-write publication](../../packages/services/storage/src/cow.rs)
flushes metadata before replacing the inactive superblock.
[BlockVolume](../../packages/services/storage/src/block.rs) supplies the
exact-block boundary. Extend these contracts for the complete record set
below. Do not add an independent commit log or a second root selector.

The existing `StorageTransaction::publish` checks a plan and returns a
receipt. The [file commit path](../../packages/services/storage/src/file.rs)
checks authority when consuming a participant in
`commit_transaction_authorized`. GigaFS additionally requires the full
authorization decision to remain valid through the durable transition.
Receipt consumption by itself cannot establish that ordering.

1. Pin one selected root. Authorize the full operation against its old
   state, including both parents, any replaced target and security changes.
   Bind request ID, caller, capability lineage, expected revisions and all
   [live epochs](BOUNDARIES.md). Serialize writers per volume. Preflight
   bounded participant slots, space, audit capacity and response storage.
2. Prepare successors privately. Write only into disjoint reservations.
   Read back and verify data, then flush. Stage and verify the metadata
   closure including names, lengths, ACLs, labels, allocation, ID frontier,
   quotas, protection descriptors and required audit intent. Flush again.
   A conditional change validates against the predecessor, never against
   the rights it is about to grant.
3. Under the same serialization fence used by revocation, recheck sender,
   permissions, revisions and device session. If withdrawal won, discard
   preparation. Otherwise hold the decision stable through publication.
   Require a qualified atomic replacement of the inactive root and durable
   flush. An ordinary block write cannot substitute for that guarantee.
4. Bind any required external freshness commitment to that exact durable
   root before releasing a successful result. Consume matching participant
   receipts once, expose all successors together, settle quotas and deliver
   the audit outcome. If the operation won the fence, later withdrawal
   prevents future use without undoing the durable change.

## Interrupted operations

| Last known event | Required behavior on reopen |
| --- | --- |
| Failure before root replacement was issued | Keep the committed predecessor. Ignore private images, even if every digest passes. Reconcile abandoned reservations from validated reachability. |
| Replacement attempted, flush uncertain, device removed or acknowledgement lost | Poison the session. Return outcome unknown, quiesce users and recover from fresh reads. Resolve the original transaction ID before any retry. |
| Durable root ahead of a required external freshness record | Freeze ordinary access. Only a reviewed reconciliation proof may complete the interrupted binding. Never advance the trusted record from a disk claim alone. |
| Durable result, client did not receive it | Report the authenticated committed outcome on exact retry if available. Otherwise require reconciliation. Never blindly reapply. |

## Read-only selection before service

1. Reacquire owner-approved inspection authority for the exact medium.
   Bound header reads, geometry, versions and required algorithm identifiers
   before allocating. Reject unknown incompatible features, critical
   records or unknown security semantics, including on read-only export.
   A recognized read-only-compatible extension permits inspection only if
   all relevant validation remains available. Never reinterpret a newer
   unsupported volume as an older writable one.
2. Validate each published candidate independently using
   [reachable-state recovery](../../packages/services/storage/src/recovery.rs).
   Validate full graph bounds, digests, authenticated bindings where
   required, object uniqueness, edges, child generations, allocation,
   ID frontier, quota reconstruction and security completeness. Enforce
   work and scratch limits. Never combine trees or accept an orphaned
   staging record. The existing pair selector requires identical roots at
   equal generations or adjacent generations for a distinct valid pair.
3. Select only a complete authorized candidate. A sole valid fallback must
   also meet owner freshness requirements. Inconsistent pairs, no valid
   graph, unresolved rollback or incomplete protection require quarantine.
   Diagnostic inspection never authorizes automatic repair or a downgrade.
4. Treat reachability as evidence of state only. Follow the separate
   [authority checkpoint and recovery guard](../../packages/services/storage/src/authority_checkpoint.rs)
   for authenticated owner-approved grants and anti-replay state.
   Revalidate current policy, retire old handles and issue fresh bindings.
   Require separately authorized preview and validation for repair or
   restore. Operational rollback cannot lower committed security floors.


## Inspecting a borrowed image

`GigaFsImageView` accepts an immutable in-memory slice with a canonical volume
header at byte zero. The declared block count times block size must equal the
slice length. A caller supplies one exact block-sized output slice.
A wrong-sized output or out-of-range block leaves it untouched. The existing
superblock decoder can inspect either copy. Use `inspect_superblocks()` to get
independent primary and secondary results in the header's declared slot order.
A valid result remains available when the other copy has an unsupported version.
The report leaves generation selection to the caller and conveys inspection
results only. It grants no activation, mount, or write authority.

The [hosted in-memory example](../../packages/services/storage/examples/gigafs_in_memory.rs)
builds a synthetic image and reads its final block. The view borrows memory
without allocating or issuing I/O. Gigakernel and EFI require separate target
and owner integration evidence.
