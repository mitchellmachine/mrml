# Gitd Storage owner pilot proposal

The first owner-backed pilot uses the existing bounded, single-pack SHA-1
intake. It needs a dedicated Linux Storage owner that can reserve bytes
and inodes on a disposable export and recover that reservation after its
process restarts. This proposal describes the Gitd consumer contract.
The [streamed generation proposal](STREAMED_GENERATION_VERIFICATION.md)
covers the separate large-generation verification prerequisite.

## Current boundary

The hosted [ingest command](../../../packages/services/gitd/src/main.rs)
authenticates the configured catalog and snapshot signer.
[Intake](../../../packages/services/gitd/src/mirror_ingest.rs) verifies
the signed statement before calling `publish`, which opens
`publisher.lock`, writes the candidate, checks the graph and commit
policy, and eventually replaces the active pointer. Neither call receives
a Storage reservation. The existing
[`OwnerRequest` and `compare_record`](../../../packages/services/gitd/tests/mirror_intake_resources.rs)
calculate demand and compare supplied records.

Storage's [volume owner](../../../packages/services/storage/src/session_volume_open.rs)
provides bounded reads, and its
[immutable generation owner](../../../packages/services/storage/src/block_service/hosted_immutable_generation.rs)
binds block sessions and pins. The
[recovery journal](../../../packages/services/storage/src/recovery_journal.rs)
requires its own provisioned durable backend. None of these interfaces
enrolls a hosted Gitd export, guarantees its byte and inode budget, or
settles a Gitd attempt. The Git Authority
[Unix channel](../../../packages/services/git-authority/src/unix.rs)
provides a peer-credential and bounded-message pattern for a distinct
Storage endpoint.

## Proposed owner operations

Deployment enrolls the export and owner independently of the Gitd request.
Enrollment binds an opaque export ID to the exact backing and directory
capability. The owner authenticates the Gitd caller and holds the allocation
and serialization authority for that export. Each exchange binds the
authenticated owner, protocol version, request nonce, and exact request.

| Operation | Gitd request | Authenticated Storage result |
| --- | --- | --- |
| `BeginAttemptV1` | Export ID, caller-scoped idempotency ID, expected prior selection, candidate generation and verified statement digest, declared byte and inode demand | A private held-attempt capability with owner-assigned attempt and reservation IDs, owner revision, actual allocation unit and guaranteed capacity, and a staging handle confined to that reservation. The owner records the attempt before returning the grant. Repeating the same request after a lost reply returns the same live attempt. |
| `GetAttemptV1` | Export and attempt IDs, expected reservation and proposed statement digest, fresh nonce | The exact binding and current owner revision, with a held, durably committed, durably cleaned, or unavailable state. Reading the record alone grants no write or release. A restarted writer must obtain a fresh validated staging handle through the owner. |
| `FinishAttemptV1` | Exact held-attempt capability and expected owner revision, plus commit verified stage or abort | The corresponding terminal settlement only after the owner completes the durable work. Retrying or querying a terminal result is idempotent. An unresolved operation retains the hold. |

The prior selection is a generation and statement digest, or an
owner-attested empty export for genesis. The proposed statement already
binds repository, object format, generation, pack, refs, and HEAD. The
durable owner record binds both selections, export, backing, attempt,
reservation, and revision. A changed binding, stale revision, wrong peer,
replayed reply, or unavailable evidence causes the consumer to stop. The
same owner retains uncertain capacity even if Gitd exits or its client
connection closes.

The grant must enforce both resource dimensions. It covers the staging
pack, scratch, candidate files and metadata, pointer and lock work,
retained generations, and the recovery allowance that can coexist with
them. A free-space observation or caller declaration yields no grant.
The owner seals the staged candidate for verification, so the exact
handles checked by Gitd still identify the bytes used at commit. The
owner serializes selection against the expected prior digest, durably
publishes the verified stage or durably reclaims the aborted stage, and
accounts for retained data before releasing the eligible portion of the
reservation.

## Consumer integration and local acceptance

The pilot adapter would pass the already verified statement and resource
request to the enrolled owner **before** the first export write or
`publisher.lock` creation. It must take a reservation-scoped staging
handle into the pack and graph validation path. The current importer
accepts ambient paths, so the adapter needs a confined staging interface
or owner-mediated operations. A path supplied alongside a reservation
ID cannot serve as a handle. The adapter submits a commit request only
after the existing graph and commit-policy checks succeed for the sealed
stage. Owner-backed intake fails closed when its endpoint is unavailable.
No existing active export is involved in the pilot.

Use a disposable local export, the retained small `mrml.ca` fixture
scope, and the existing single-pack limits. Generation 1 selects
`refs/heads/main` at `5ddbb913602f48c1d64bbc48316e1647b287f03f`.
The complete generation 2 fixture selects the same ref at
`c79e0d92929f11627da42ab979498e919cd55349`. Their respective
statement digests are
`105fb4eec6d06176514671fc482e7586e6a86ab3eadb9e0aaa4f2af0f889aea3`
and `7c20781ae33f7def7d36c47f3a79be87010779d1d2f80852862d5914721e8e63`.
The prior 4,096-byte-unit rehearsal sized its two-generation envelope
at 50,142,541 bytes and 1,970 inodes. Use that as a comparison input.
Storage must compute the actual requirement on the selected backing.

1. Check the authenticated grant on the owned backing, then show that
   one inode short and one allocation unit short independently refuse
   before any candidate or lock write. Check that a mismatched attempt
   or export cannot supply the staging handle.
2. Interrupt the pending-stage attempt before active selection. After
   restarting the owner, reopen its record and verify the exact prior
   selection with the offline reader. Keep the hold until the owner
   proves durable cleanup for that attempt. Check that repeating the
   abort does not release capacity twice.
3. Finish a fresh complete attempt and check stock Git's exact local
   refs, symbolic HEAD, and strict object check. Reopen the owner's
   terminal record after restart. An active pointer visible before the
   final directory durability boundary must leave the hold in place.
   After durable commit, account for any retained generation and verify
   that only eligible capacity was released.

Until Storage exposes this owned capability and terminal record on
disposable backing, the consumer has no live adapter or end-to-end
owner-backed acceptance result. The ordinary file-reopen fixture and
capacity rehearsals each remain usable for their narrower checks.
