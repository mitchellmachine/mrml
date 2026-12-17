# Bounded streamed generation verification

Design review base `77945374ef9483b63e1de520cb28bcf8b6d6a0c8`. The
single-pack [Storage owner pilot](STORAGE_OWNER_PILOT.md) is the first
consumer of an enforceable reservation and durable settlement. This
separate proposal describes the verification work required for a larger
ordered generation.

## Existing constraints

The [offline validator](../../../packages/services/gitd/tests/mirror_multipack_candidate.rs#L225)
requires all ordered pairs in one call. It caps a pack and its index
individually at 16 MiB, the complete generation at 32 pairs, 64 MiB of
encoded pack/index data, 65,536 pack entries, and 16 MiB of expanded
data. It adds each header-checked pair count before decoding and keeps
the union of decoded payloads in one map. The
[pending reopen fixture](../../../packages/services/gitd/tests/mirror_pending_reopen_fixture.rs)
replays this same complete check. It preserves the selected generation
through refusal and ordinary reopen.

The retained rustc-cet main-only stock Git pack header at
`3dff72113a18132b9b38267c77cea4ea04893675` reports 450,763 entries.
Seven batches is an object-only lower bound if 65,536 entries were
allowed per batch. The actual offline limit is aggregate, so all seven
would still exceed it. That measurement sampled a pack prefix past
16 MiB. It supplies neither a complete encoded size nor a decoded
storage/work budget. The present limits remain in force. A reviewed
generation profile and exact encoded and decode measurements are
separate prerequisites for admitting this scale.

## Independent budgets within one attempt

Bind the enrolled export, exact prior selection, proposed generation,
owner revision and reservation to one canonical manifest digest. The
manifest identifies the repository and format, exact refs and HEAD, and
each ordered pack and index by digest, length and declared entries.
Reopen the attempt through the authenticated owner and verify that every
immutable handle still belongs to the exact assigned member. No pack
ordinal is marked verified until its bytes and index have passed the
per-pack validators.

| Budget | Charge and enforce |
| --- | --- |
| Per-pack decoder | Verify the length, header count, object and delta limits, bounded decoder work, trailer, and exact rebuilt index. Keep the applicable existing file and object checks. A copy of an object in another pack still consumes an entry in both packs. |
| Generation entry and decode totals | Checked sum of all declared entries and encoded lengths, and actual expanded bytes and decode work. Apply the aggregate checks to the same attempts across resume. Deduplication and a member retry confer no extra allowance. Count the verified member once per ordinal while charging each attempt to decode it against the applicable work allowance. |
| Enforceable backing | Storage reserves actual bytes and inodes on the enrolled export. Charge pack and index files, allocator rounding, directory and pointer metadata, any decoded scratch, merge and graph index files, retained generations and recovery space at their simultaneous peak. If two packs both retain a copy, both consume backing. Only owner-confirmed retirement frees the corresponding charge. |
| Unique objects and graph work | Count distinct verified object IDs in the candidate's complete union, including stored objects that are unreachable. Count distinct objects reached from selected roots separately. A repeated link still consumes checked edge, lookup or read work. Each expected object kind must agree, including for an already visited ID. Bound graph reads, bytes, frontier and working memory independently of the unique count. |

An authority can bind the maximum unique-object count to the attempt.
The verifier enforces it on insertion of a new verified ID, and treats
the Storage byte/inode hold as a separate requirement. A repeated ID
must resolve to the same kind and exact bytes within the same charged
work budget. Reject conflicting entries and repeated pack or index
identities. A low reachable count cannot discount the retained objects
or raw entries that were processed.

## Streamed verification

1. Reuse the [metered file decoder](../../../packages/tools/git/src/pack_file.rs#L362)
   on one sealed member descriptor at a time. Retain bounded per-pack
   decode and index state, and send verified IDs, kinds and object
   locators to a bounded owner-controlled index. Verify the rebuilt
   index against the declared index bytes. Keep each pack's delta
   bases confined to that pack under the existing private validation
   semantics. Graph edges can cross packs through the verified union.
2. Finalize the union only when the exact ordered member set is
   complete. A paged ID table or bounded external merge of verified
   per-pack runs can enforce the distinct ID limit without a
   generation-sized heap map. Keep verified object locations and
   payload identity in the bounded backing. Compare repeated objects
   before discarding duplicate index rows. Bound the merge fan-in,
   cache pages and spill allocation separately. Reopening interrupted
   work must verify its record and counters or conservatively replay
   the affected member with its work still charged.
3. Walk from the complete signed ref inventory, including its exact
   symbolic HEAD binding. Drive the existing strict
   [commit, tree and tag link rules](../../../packages/tools/git/src/repository.rs#L2502)
   with a bounded loader over the sealed union. Store queued/visited
   IDs and verified kinds in bounded backing and keep only limited
   buffers in memory. Recheck the expected kind on every reference,
   including requests that need no second expansion. Stop on absent
   objects, conflicting kinds, unreadable backing or exhausted limits.
   A graph pass over a subset of the manifest cannot produce completion.

The decoder itself has per-pack vectors proportional to the bounded
header count. The existing
[`verify_offline_object_closure`](../../../packages/tools/git/src/repository.rs#L2446)
uses borrowed payloads, a resident pending vector and a linear `seen`
vector, with one limit covering multiple graph dimensions. The fixture
[`validate_fixture_pack_graph_with_extents`](../../../packages/tools/git/src/repository.rs#L2064)
has separate object, frontier and byte parameters, but indexes one
pack and holds traversal state in RAM. The released
[`import_pack_file_validated_commit_tips`](../../../packages/tools/git/src/repository.rs#L1908)
installs from one pack and can consult repository objects for a delta
base. It cannot enforce the manifest-only lookup required here. These
paths do not supply an owner-bound union index or separate, persisted
entry, unique-object and footprint accounts.

## Selection, recovery and qualification

Submit a completed attempt only after the sealed refs and HEAD, each
member and index, the entire reachable closure, and the existing commit
policy all verify. Serialize against the expected prior generation and
statement under the owner. The existing [publication order](../../../packages/services/gitd/src/mirror_ingest.rs#L230)
syncs the candidate, persists the generation name, replaces the active
pointer, then finishes the export-directory sync. A future owner must
also durably bind this operation to the attempt and settle it. Pointer
visibility alone cannot release backing. Reconciliation retains the
hold until it confirms the exact durable outcome or reclaims the
attempt under the confirmed prior selection. Reader pins and retention
remain charged independently of temporary candidate cleanup.

- Check exact count fit, one over, duplicate-entry charges, distinct-ID
  charges, and independent byte/inode refusal. An object appearing in
  two packs must consume two entry slots while occupying one union ID.
- Check a complete cross-pack graph and omitted, reordered or
  substituted members before selection. Confirm a bounded resident
  working set and fail-closed reads when frontier, graph-work or
  backing limits are reached.
- Reopen the same attempt and manifests after interruption. Check the
  boundary before selection, the visible pointer before final sync,
  and durable completion. Keep prior reader pins usable and prevent
  release twice on repeated settlement.
- Verify exact final refs, HEAD and object connectivity with stock
  Git in the disposable owner-backed pilot. The released single-pair
  serving path has separate compatibility and response bounds.

**Developer traversal fixture.** Build the same test harness described in
the [offline mirror guide](../testing/VERIFIED_LOCAL_MIRROR.md#reopen-a-saved-pending-fixture).
Set `MRML_GITD_FRONTIER_ROOT` to an absolute, nonexistent directory under
the worktree. Run the ignored selector
`mirror_multipack_candidate::mirror_file_frontier_fixture::file_frontier_matches_memory_and_refuses_short_caps`
with `--ignored --exact` and `--nocapture`. It compares the exact IDs from
the in-memory checker against the file-backed frontier and visited files.
The four-object closure fits a three-record frontier and a four-record
visited file. Lowering either capacity refuses and preserves the selected
generation-2 statement. The fixture's decoded object bodies are still
resident in memory. An owner-bound object index, enforceable reservations,
and durable activation remain separate integration gates.

### Retained body lookup

The [extent reader](../../../packages/tools/git/src/scratch_extents.rs#L322)
already debits the kind marker, body and object rehash before it reads.
It reads through the same writable scratch members used for decoding
and checks their path identity. The
[single-pack fixture](../../../packages/tools/git/src/repository.rs#L2064)
keeps those members private and returns the pack and index, with no
retained body reader. The
[pack index](../../../packages/libraries/git-core/src/pack_index.rs#L51)
finds an entry by ID and gives its encoded offset. The
[file decoder](../../../packages/tools/git/src/pack_file.rs#L362)
checks and replays a whole pack. Neither provides a checked body lookup
at that offset. The
[selected-arrival reader](../../../packages/tools/git/src/arrival_pack.rs#L877)
requires an activated arrival snapshot, which is outside this fixture.

A test-only adapter can use the metered decoder to fill one
fixture-owned extent file per verified pack. Keep a bounded
ID-to-extent catalog in memory. Complete verification of both ordered
pairs, including the exact rebuilt indexes and agreement for duplicate
IDs, before exposing any body to traversal. Pin and check the
read-only descriptors against the setup writers, then close the
writers. Extract the extent read and metering logic so traversal
uses those descriptors with no path lookup, ambient fallback, or
pack replay. Debit the shared read-and-rehash budget before any
body I/O. Check extent bounds, object ID and kind, including the
expected kind of a repeated link. Only one decoded body needs to be
resident during traversal.

The next test can reuse the existing four reachable IDs and compare
their kinds as well. Use the same frontier and visited limits for both
runs, give the first run its exact body-read work budget, and reduce
that budget by one for the refusal. Check the saved selection bytes
after both runs. Read-only descriptors in this fixture belong to the
test. Actual intake needs an authenticated Storage owner to retain
sealed member and index handles bound to the export, reservation,
attempt, candidate generation and manifest digest. The owner must
keep the handles and backing valid until durable settlement or
reclamation.
