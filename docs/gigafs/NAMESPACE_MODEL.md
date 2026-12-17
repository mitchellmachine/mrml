# Native namespace checkpoint

[Design index](README.md) | [Offline acceptance](ACCEPTANCE.md)

The Rust model owns a single empty root and a fixed number of live file
entries. It uses Storage's name, identity, directory and allocation
primitives. Names compare as exact UTF-8 bytes. The caller supplies a unique
volume identity for each model lifetime. The root uses local ID 1 and file
IDs begin at 2. Rename preserves the file ID, including at full capacity.
Removal frees an entry slot, and a later create gets a fresh ID.

The synthetic checkpoint uses two entry slots and a fabricated volume.
Create `a` and `b` to obtain IDs 2 and 3. A third create must fail, and
renaming `a` over `b` must leave both entries intact. An ID with the same
local number from another volume must fail. Remove `a` and recreate it.
The new ID is 4, and a rename or remove using ID 2 must leave the replacement
and the other entry intact. Separately, a successful rename at capacity
preserves the original ID and uses exact case-sensitive lookup.

Enumeration copies the current live name and ID pairs into a caller-provided
slice in ascending UTF-8 byte order. Case stays significant and the model
performs no normalization. The returned count identifies the written prefix.
A short slice returns a capacity error and leaves the entire slice intact.
An empty model writes nothing. A rename changes the entry's position when
its new name sorts differently and preserves its ID. Removing and recreating
a name causes enumeration to report the new ID.

Paged enumeration follows the same ordering and writes only as many
entries as fit in the caller's slice. A continuation is returned only when
more entries remain. An empty namespace returns zero entries and no
continuation, even with an empty slice. For a nonempty namespace an empty
slice is a capacity error. Each cursor carries the model's volume ID,
mutation generation and last returned name. A foreign volume or a changed
generation is refused before the output is touched. After a stale
continuation is refused, restart that directory from its first page.
Each synthetic model lifetime requires its
own unique volume ID. A continuation scans only the current model's
in-memory entries. It carries no permission, guest identity or durable
snapshot.

The separate nested model uses a fixed number of directory slots, including
the root, and a fixed entry capacity per directory. It creates empty file
or directory entries and resolves exact native names under a supplied
parent ID. A bounded walk can follow up to one name component per directory
slot. Same-parent rename verifies the expected child ID and preserves the
subtree and its IDs. Refusals leave the namespace and allocation frontier
intact. The nested model lists a supplied parent's children with the same whole
list and page ordering and buffer rules as the flat model. A continuation
checks the exact parent ID and that directory's mutation generation. Changes
to a different parent's children leave the continuation valid. The nested
model supports removing an empty synthetic file binding by exact parent,
name, and expected ID. That frees one entry slot and invalidates only the
modified parent's continuation. Recreating the name gets a new ID.
An empty file can also move between distinct parents using both exact
parent IDs, both names, and the expected file ID. The move preserves the
file ID and invalidates only the two changed parents' continuations.
An empty synthetic directory can be retired by exact parent, name, and
ID. Retirement releases its directory slot, keeps the old ID retired,
and invalidates that parent's continuation. The root and nonempty
directories are ineligible.

The nested model's visit_children method calls a synchronous visitor for each
immediate child, in exact UTF-8 byte order, under one immutable model borrow.
It first checks the supplied parent, then scans the occupied positions once
and sorts the live references once in scratch sized for N references, where
N is the configured per-directory capacity. An empty directory makes no
callbacks. The former four-row traversal scanned 30 positions for ten live
entries over three pages. The single-pass traversal scans ten. Callback work
has its own resource cost. The method returns when the traversal completes
and exposes no snapshot or suspended cursor.
Use visit_children_until when only a prefix is needed. A ControlFlow break
returns the supplied value and prevents further callbacks. Early stop
does not shorten the scan or sort required for canonical name order.

For offline subtree inspection, supply a live directory ID and a maximum
relative depth to visit_subtree_until. Direct children have depth one.
The visitor expands parents breadth-first in discovery order and visits
each parent's children in exact UTF-8 byte order. It returns each
binding's depth, parent ID, native name, child ID and kind. The starting
directory is excluded. A zero bound validates the starting directory
without emitting rows, and a bound above the configured directory slot
count D is refused. A callback break ends traversal immediately. The
visitor follows child bindings under the supplied root during one
immutable borrow. The caller chooses the root within its existing view.

The queue reserves D directory ID/depth pairs and the ordering helper
uses N optional entry references, where N is the per-directory entry
capacity. There is no heap allocation or recursion. For P expanded
directories, lookup takes at most P times D slot probes and the scans
take at most P times N entry probes, with one sort per expanded parent.
At most D directories are expanded and each live binding is emitted at
most once. A break skips the remaining callbacks and parent expansions.
The current parent's scan and sort already happened before its first
callback.

A complete walk with one full child visit per expanded parent has the
same per-parent scan and sort work. Repeated one-row pages rescan the
parent's occupied prefix. A three-entry star takes three entry probes
with the subtree visitor and nine across three one-row pages. This
compares logical entry probes and excludes lookups and sort comparisons.
The compile-only Storage example finds an existing file ID and reports
its relative depth and current parent ID after a move within the view.

The nested model exposes find_name_matches and
find_name_matches_with_completion for exact native-name matches in a
preselected synthetic subtree. The Storage caller example uses both.
A parent-local lookup needs the parent ID, and component resolution
needs a known sequence of names. The match queries filter the typed
subtree visitor to find repeated basenames inside a view.
Each result contains its parent ID, child ID and kind. Distinct parents
produce distinct bindings in the visitor's breadth-first order, with
siblings in exact UTF-8 byte order. Matching uses case-sensitive
StorageName equality. The caller retains the same child ID after an
in-view move and receives its current parent ID on the next search.

The caller supplies the depth bound and a result slice. The prefix-only
variant stops when the slice fills and preserves its unused suffix.
An empty slice returns zero without validating the view or traversing it.
Both variants add constant scratch beyond the visitor and caller buffer,
and leave directory generations intact. The caller selects a root within
a view already authorized under the [Storage boundary](BOUNDARIES.md).
Selecting that authorized view is outside this in-memory model.

When a caller needs to decide whether to offer **More results**, the
completion variant returns the number written and a has_more flag.
Offer the control when that flag is true. The visitor stops at the
first additional exact match and stores only the requested prefix.
An exact fit and a search with no matches both set has_more to false.
With a zero-length buffer, the variant checks whether any match
exists within the supplied depth and view. A same-name sibling outside
that view does not affect the flag.

The flag describes this bounded in-memory search. To show more rows,
the caller can repeat the search with a larger bounded buffer. Each
search uses the current model, with no saved traversal position.
Confirming an exact fit can require walking the remainder of the view.
The existing result order, case comparison and stable IDs apply.

A files-only picker supplies the file kind to the completion variant.
The visitor checks both name and kind before writing a row or setting
has_more. A same-name directory elsewhere in the selected view can
still contain matching files, and the directory binding itself uses
no result slot. A second matching file makes has_more true when the
buffer holds one row. With room for both, both file IDs are returned
in the same traversal order and has_more is false.

Nested inspection reads a child's native name, kind, and stable ID under
an explicit parent. An optional expected ID rejects a stale name binding.
Inspection leaves the directory generation and outstanding continuations
intact.

A synthetic directory binding can move between distinct parents while
retaining its ID and every descendant. The model checks the destination's
existing parent chain for cycles before changing either parent. Only the
two changed parent listings are invalidated. The moved directory's own
content cursor remains valid.

The subtree move checks ancestry using a temporary array of directory edges
and releases it after the check. The existing directory slots and entries
remain the source of truth. At most one scan collects edges, followed by
an in-place sort and binary searches along the proposed parent's ancestry.

The synthetic 16-directory fixture measures slot and live-entry visits in
the ancestry check. Sorting and search comparisons are outside these counts.

| Fixture | Prior slots / entries | Current slots / entries |
| --- | ---: | ---: |
| Root destination or self rejection | 0 / 0 | 0 / 0 |
| Wide tree, cross-parent check | 1 / 15 | 16 / 15 |
| Deep tree, cross-parent check | 118 / 119 | 16 / 15 |
| Deep tree, cycle refusal | 117 / 117 | 16 / 15 |
| Deep tree, all entry slots full | 118 / 431 | 16 / 64 |

The temporary array trades bounded scratch and extra shallow-tree work for
fewer repeated scans in deep trees. These are deterministic probe counts
for the model, with no latency claim.

Subtree inventory takes a directory ID and reports directory and regular
file bindings by relative depth. Direct children are at depth one and
the selected directory is excluded. An empty subtree writes zero rows.
A short slice reports the required row count, with no output changed.
Errors also leave the output intact. The iterative traversal uses D slot
indices, D pairs of counters, and D visited flags for D directory slots.
A slot is marked when enqueued, including the starting directory. Each
reached directory is scanned once, with at most N entry slots per scan.
Looking up a directory ID still takes up to D slot probes. Membership
takes one flag read per child directory. In a full eight-directory chain
or star, the previous queue scan made 1 + 2 + ... + 7 = 28 membership
comparisons, while this traversal reads seven flags. The extra scratch
is one byte per slot. These are logical namespace counts.

Typed resolution returns the final modeled object ID and kind from an
explicit directory ID and an already validated component slice. The
length is checked before lookup. An empty slice returns the starting
directory when it is live. A missing name or an intermediate file refuses
the walk. The walk uses constant scratch and at most one bounded directory
and name lookup per component, plus validation of the starting directory.

Reverse inspection takes a live parent directory ID and a child ID. It
returns the current native name and kind for a direct child, including
after rename. A stale child or a child under a different live parent is
missing. A foreign ID is refused. The operation uses constant scratch,
probes at most D directory slots and N child entries, and leaves listing
continuations valid.

Typed whole and paged listings include each child's kind. They share the
existing bytewise order, output prefix, refusal and continuation rules.

A child summary counts file and directory bindings directly under one live
parent and reports its unused modeled entry slots. It uses constant scratch,
skips descendants, and preserves listing continuations. The slot count
describes the parent entry array, independently of other model limits.

Ancestry paths copy current directory names and IDs into a caller slice in
ancestor-to-target order. The ancestor is excluded. The query validates
both endpoints, visits at most D directory slots and D times N entries,
then sorts at most D edges and performs at most D binary searches. Two
fixed arrays sized by D hold the edges and path. A short slice or another
refusal leaves the slice unchanged. Only the returned prefix is written,
and listing continuations remain valid.

Paged listing scans the parent's occupied prefix once and sorts eligible
entry references in temporary scratch with N slots. An empty parent probes
zero slots. With 16 slots, the previous scan probed 32 slots for one live
entry and 112 for six eligible entries returned in one page. The same
fixtures now probe one and eight slots, respectively. These counts exclude
sorting comparisons and the lookup of the parent, which depends on model
capacity. Ancestor depth adds no entry probes to the page.

A binding lookup by stable ID returns the current parent, native name,
and kind after rename or move. The root has no parent binding. A missing
local ID or a foreign ID is refused. This synthetic read scans the live
directory bindings with constant scratch and preserves continuations.

For example, a caller that already has an authorized view rooted at
left can retain the stable ID of a focused file below it. Use
locate_binding_in_view with that root and ID to refresh the current
parent, native name and kind after an in-view rename or move. If the
file or its parent moves outside left, the lookup returns None without
a destination. A same-name replacement has a different ID and is a
separate binding. The lookup excludes the supplied root itself and
preserves outstanding continuations.

This helper walks only descendants of the supplied root and stops at
the requested ID. It uses the subtree visitor's fixed queue and
per-parent ordering scratch. A miss can expand up to D directories
and scan up to D times N entry slots, with one lookup and sort per
expanded parent. The caller selects and authorizes the view separately
under the [Storage authority boundary](BOUNDARIES.md).

Use locate_binding_in_view for one saved ID, such as the focused file.
For several saved selections, pass the IDs in request order to
locate_bindings_in_view and provide one result slot per ID. For example,
a request for Notes followed by Draft returns their current bindings in
that order, even if the displayed rows are sorted Draft then Notes.
Repeated requests keep their own slots. The selected view and current
displayed rows still come from the caller.

For M requests, the batch accepts M at most D times N, and shape or
invalid-root errors preserve the supplied buffer. Unreachable IDs yield
None without a destination. One bounded walk compares each emitted
binding with at most M requests, for at most D times N times M ID
comparisons. Scratch is the existing visitor space plus constant extra
state beyond caller output. In the synthetic fixture, three individual
lookups emit eleven rows in total and a complete batch walk emits four.
This counts rows visited. The batch trades per-row comparisons for
shared parent scans and sorts.

A successful batch lookup answers the requested IDs. For example, when
both requested files are direct children, the walk can finish after
their rows and leave queued subdirectories unvisited. If a file's ID
is no longer in the selected view, the walk reaches the end of that
view and leaves its result slot empty. The
[hosted picker example](../../packages/services/storage/examples/gigafs_in_memory.rs)
shows a batch with an ID that moved out of view.

The [batch and subtree APIs](../../packages/services/storage/src/directory/gigafs_nested.rs)
use D queued directory IDs with depths and N entry references for one
parent at a time. Each expanded parent requires a directory lookup of
at most D slots and an entry scan of at most N slots, followed by a sort
of its live entries before any callback. An early finish avoids expanding
later parents. It establishes the requested bindings without validating
the entire view.

To read every descendant binding in the selected view, call
`visit_subtree_until` with the model's directory capacity D as the depth
bound and return `ControlFlow::Continue(())` from each callback. A successful
completion supplies every row with its depth, parent, native name, ID,
and kind. If only file and directory counts by depth are needed, use
`inventory` instead. It traverses the subtree without sorting names,
uses three D-sized scratch arrays, and reports the required depth rows
if the caller's output is short.

For a paged picker, start with the preselected directory of the caller's
authorized view. Save the focused row's ID and append only the returned
prefix on load-more. Stop when the returned continuation is `None`.

In the hosted in-memory model, a caller retaining a stable file ID can use
`locate_binding` to recover its current parent, exact native name, and kind
after a move or rename. For a file-only query, accept a binding only when its
kind is `File`. A missing ID returns `NotFound`, and the root has no parent
binding. The scan is bounded by the model's directory and entry capacities.
It leaves the namespace unchanged, grants no access, and does not refresh a
stale page cursor. For a caller-selected subtree use `locate_binding_in_view`
and handle absence from that view.

A continuation belongs to the exact parent and its generation in this
in-memory model lifetime. It records the last native name returned.
`enumerate_page` and `enumerate_page_typed` share the same continuation
because both walk the same name order. You can change the output
capacity between calls. For example, read two rows on the first call,
then resume with room for one. A sibling-directory edit leaves the
continuation usable.

To obtain a page and a selected child's binding from the same current model
state, make both calls under one immutable model borrow. First resolve the
ID with locate_binding and keep it only if its parent matches the listing.
Then call enumerate_page_typed and publish the binding only when the page
succeeds. A stale continuation leaves the page buffer untouched. Restart
without a continuation after a stale result. A parent cursor guards that
parent's listing and provides no model-wide revision or snapshot. A binding
in the parent may be outside the current page.

Renaming a child in the current directory invalidates the old
continuation. On `StaleCursor`, keep the displayed rows until the caller
refreshes. Start that refresh with no continuation and use only the newly
written rows. A rename can move a saved ID onto a later page. Keep the
focus candidate tied to the ID and restore it only when a current
displayed page contains that ID.

The [hosted picker example](../../packages/services/storage/examples/gigafs_in_memory.rs)
checks both a rename across a page boundary and a smaller output buffer
on continuation.

The example's focus helper uses locate_binding_in_view and checks for a
current direct binding in those displayed rows. A live descendant on an
undisplayed page and the selected root itself both yield no focus candidate.
A same-name replacement also has a different ID. The caller can keep
focus on an existing control such as Refresh when there is no candidate.
The selected directory and stored ID describe the synthetic view and
focus preference. Authorization remains with the caller.

If a sibling is removed and recreated under the same name in a live
parent, start a fresh page and keep any saved selections keyed by ID.
The new row has a new ID. A still-live saved ID may be on another page,
so its absence from the current rows alone only rules out restoring focus
on this page. Use the scoped binding lookup when the caller needs to
check whether the saved ID is still reachable in the selected view.
An absent result does not disclose any binding outside that view.

For an explicit name check under a known parent, use
[inspect](../../packages/services/storage/src/directory/gigafs_nested.rs)
with the exact native name and the saved ID. A live binding at that name
with a different ID yields StaleObject. A missing name yields NotFound.
Use lookup by name when the caller intends to discover the current ID,
and treat that ID as a separate selection. A retired parent requires
the caller to choose a current view before refreshing its rows.

The example also refreshes multiple selections against the displayed
page. It batches the saved IDs, then retains each only when the current
direct binding matches a displayed name, ID and kind. Retained IDs stay
in request order, with an empty slot for an item scrolled off the page
or replaced by a different ID. An empty display or a page with no
matching selection yields no focus candidate. The caller can keep focus
on Refresh. The example returns only IDs from matching displayed rows.

### Labels and focus in a picker adapter

A typed page supplies the native name, stable object ID, and kind for each
row under the supplied parent. A subtree match supplies the parent ID as
well as the child ID and kind. Use the exact native name for model lookup.
Use the stable ID to remember the selection through a rename or a refresh.
The adapter chooses the human-readable label and the context that makes it
distinguishable in keyboard navigation, text output, or speech.

For example, an already selected synthetic view can contain a file named
`Draft` under `Inbox` and another named `Draft` under `Archive`. A
subtree search can return both. An adapter can show or announce
“Draft, file in Inbox” and “Draft, file in Archive” using context from the
displayed view. Each row carries its own stable ID. If the Inbox row had
focus, a refresh may restore focus only to that ID on a current displayed
row. If only the Archive row is displayed, keep focus on an existing
control such as Refresh. The shared label does not select the Archive row.

Two different native names in the same parent can also look or sound alike.
For example, an adapter may present U+00E9 and U+0065 followed by U+0301
with the same label. Keep both rows and choose distinguishing context
for the caller even when their parent is the same. Store each row's
stable ID for selection and focus, and use its exact native name for
model lookup. A rendered label or formatted path is presentation data
and may correspond to more than one row.

The [synthetic example](../../packages/services/storage/examples/gigafs_in_memory.rs)
checks exact-name matches under distinct parents in
`exact_subtree_matches_preserve_distinct_bindings_and_page_state`.
Its `multi_selection_keeps_only_exact_displayed_bindings_in_request_order`
fixture checks the direct-page filter and same-name replacement, while
`picker_rejects_cached_selection_after_view_retirement` checks the retired
view. These cases exercise model rows and focus candidates. The adapter
decides how to expose labels, keyboard order and focus, and announcements.

For M saved IDs and P displayed rows, the post-filter adds at most
M times P row comparisons and uses two fixed arrays of M slots.
The batch adds its existing bounded walk for a nonempty display.
An empty display returns before that walk. The example contains
two saved IDs and at most two displayed rows.

### Refreshing breadcrumb context

Keep the saved selection ID and read the [example's breadcrumb](../../packages/services/storage/examples/gigafs_in_memory.rs)
from the same selected in-memory view used for the picker. Use a returned
Written prefix for text or speech, formatting its native names only
for presentation. The breadcrumb provides context for a descendant;
focus still follows the existing displayed-row rule above.

For example, if a selected file appears as Inbox, Draft and is renamed
to Revised inside the view, refresh the breadcrumb using the same ID.
The new prefix can be announced as Inbox, Revised. Keep the saved ID,
and restore focus only if the renamed row appears in the current page.
If the current page does not contain it, keep focus on a control such
as Refresh.

A Needed result gives the output length for a retry. The caller buffer
may still contain the previous read, so consume rows only after Written.
If the file leaves the view, Unavailable supplies no rows. Clear its
displayed breadcrumb and leave focus on a current control. When the
selected root is retired and the read returns an error, have the caller
choose a live view before trying again.

### Refreshing a directory and a saved selection

The example's navigation summary takes an existing synthetic view root,
the directory to display, a saved object ID, and a caller-owned row
buffer. A ready result contains the directory's immediate-child counts,
the length of the typed row prefix, and the saved object's current
binding when it is reachable below the view root. Native names and IDs
stay in the rows. The caller formats labels, and chooses whether to
navigate to a moved selection's current parent or update its breadcrumb.

For example, after Draft moves from Inbox to Archive inside the view,
refreshing Inbox still returns Inbox's current rows. The same saved ID
resolves under Archive. When the item leaves the view, the selection
result is empty and the Inbox listing remains usable. A requested
directory outside the view yields DirectoryUnavailable. If the buffer
cannot hold all immediate rows, Needed reports the required count
without changing the buffer. Use the existing typed page API when the
caller wants fewer rows at a time.

The remaining directory slot count covers the entire model, including
the slot already occupied by the root. A parent can have free entry slots
while the model has no directory records left. Files use parent entries
without consuming directory records. The query counts vacant records
with constant scratch and leaves outstanding continuations valid.

The external example's hosted selectors separately check the batch
lookup and its displayed-row filter. The compile-only example object
covers the caller recipe, including code in main that the hosted
selectors do not execute. These fixtures use supplied in-memory rows
and views. A real application chooses its displayed rows and fallback
under its existing policy.

Run the synthetic cases through the Storage host suite:

```text
mrml test org.mrml.service.storage --target windows --release --output structured
mrml test org.mrml.service.storage --target linux --release --output structured
```

The flat model also supports removal and listing. File contents, payload
budgets, quotas, mounted providers,
guest transport, and on-disk behavior are outside this checkpoint. Its
typed operations give a future admitted provider a narrow call surface.
Storage retains all authority and provider admission decisions.

### Portable namespace ordering

The flat and nested synthetic views share the dependency-free
Gigafs namespace ordering library.
It orders exact native UTF-8 bytes and keeps the adapter's row identity
attached to each result. The Storage callers continue to validate their
own parent and generation, then project the ordered rows into the caller's
typed output as before. Future adapters would own those boundary checks
and supply rows from a view they already selected.

The ordering core takes a fixed-capacity row array and a caller-provided
array of the same capacity for borrowed references. It scans the occupied
prefix and sorts the candidates in place. This operation has no global
allocator, process, thread, host path, or boot-services dependency.
The caller must supply the row storage and scratch, and budget stack
for the sort and its own wrapper. The current Storage wrappers may put
their fixed arrays on the stack. Integrations that choose larger
capacities must provision memory explicitly.

The library's fake consumer shows the minimum read contract for one
unchanged view. Keep typed row identities, start without a key, and
resume strictly after the last native key when a page reports more rows.
With an occupied view and an empty output buffer, report Capacity and
leave the output and scratch untouched. A caller can retry that read
with the same key and a nonempty buffer. Exact name ordering and the
returned prefix are independent of any display label.

This consumer is test-only. The library can target no_std environments
with caller-owned row storage and scratch. Today's full synthetic model
and its public cursor checks still live in Storage alongside its service
dependencies. A future Linux, Windows, or Gigakernel caller must select
and check its view through the applicable owner boundary. A future UEFI
caller would supply an already selected read-only view and explicit
scratch. The fixture performs neither native policy translation nor I/O.

This checkpoint implements no on-disk mechanism. The design decisions are
tracked separately in the [review log](../patents/REVIEW_LOG.md).

## Four-target evidence

Record the exact linked artifact and target, the result of fabricated
read-only execution, and the evidence for native access policy separately.

| Target | Exact target linkage | Fabricated read-only execution | Native access policy |
| --- | --- | --- | --- |
| Linux | Pinned Debian x86_64 GNU hosted ordering library and Storage harness qualified. | Two ordering and three Storage selectors passed on fabricated rows and grants. The fabricated picker read fixture passed on the pinned host, covering exact fit, one-byte-short output, missing binding, and wrong ID. | Linux credentials, POSIX access checks and SELinux translation require separate adapter evidence. |
| Windows | Pinned x86_64 Windows gnullvm hosted ordering library and Storage harness qualified. | The same five selectors passed. The fabricated picker read fixture passed on the pinned host, covering exact fit, one-byte-short output, missing binding, and wrong ID. | Windows tokens and NTFS access checks require separate adapter evidence. |
| Gigakernel | The isolated x86_64-unknown-none fixture compiled to an AMD64 ELF64 relocatable and its fixture symbol was inspected. Runtime linkage remains unresolved. Keep Storage ownership in the service and preserve the kernel dependency direction. | No target execution was performed. | Capability admission and lifecycle remain with the existing owners. Native adapter evidence is pending. |
| UEFI | The isolated x86_64-unknown-uefi wrapper linked as an AMD64 EFI application. Offline PE inspection confirmed format, subsystem, the efi_main entry point, and empty import directories. | No target execution was performed. | The proposed boot owner supplies an already-admitted bounded read-only source and caller-owned scratch. Firmware and post-exit admission require separate evidence. |

Hosted no_std compilation establishes a library property on the host
target. UEFI needs its own exact target linkage. The first proposed UEFI
application would be loaded from the ordinary EFI System Partition and
read only the bounded source supplied by its owner. This design has no
firmware boot path from a raw GigaFS partition. A later post-ExitBootServices
consumer would need explicitly retained rows with a valid lifetime and
separate admission.

## Caller-owned directory export

For a whole-directory export from an already selected in-memory parent,
call `enumerate_typed` once into caller-owned rows and retain only the
returned prefix. The operation checks capacity before writing and sorts
that prefix in place by exact UTF-8 name bytes. Rows carry stable IDs and
kinds separately from presentation labels. Two readers can independently
iterate over chunks of the same borrowed prefix without copying rows.

Budget `capacity * size_of::<(StorageName, StorageObjectId,
StorageObjectKind)>()` bytes for the output array, plus iterator state per
reader. The whole export uses no second row array and performs no heap
allocation. This accounts for row storage, excluding the existing model
and the sort's temporary stack use.

A retained prefix describes the contents when copied. For current
results, reread the live parent. If it changed after a live page read,
discard its stale continuation and restart. Stale continuation refusal
leaves caller output intact.


## Reusable in-memory picker read vector

Reuse the namespace setup from
[exact_subtree_matches_preserve_distinct_bindings_and_page_state](../../packages/services/storage/examples/gigafs_in_memory.rs#L815).
It already demonstrates that an exact name can match distinct bindings
inside the selected view while omitting a same-name binding outside it.
The [private read fixture](../../packages/services/storage/src/filesystem_open/application_read_tests.rs#L125)
separately exercises the exact open snapshot and live recipient boundary.
The separate shared fabricated picker fixture executes the combined byte-read vector on pinned Windows and non-root Debian. These checks establish no supported mount or native filesystem. The target artifacts were inspected offline without boot or firmware execution.

Use a fabricated principal and a read-only grant for the synthetic
`view` subtree. Use the existing distinct stable IDs from the fixture,
with the symbols below standing for those typed IDs. Supply the byte
arrays from an in-memory read source scoped to this test.

| Fixture binding | Stable ID | Expected bytes |
| --- | --- | --- |
| `view/left/Draft` | L | `[0x4C, 0x01]` |
| `view/right/Draft` | R | `[0x52, 0x02]` |
| `outside/Draft` | X | `[0x58, 0x03]` |

1. Enumerate the selected view. Check that both visible rows have the
   native name `Draft` and distinct parent and child IDs. The caller can
   show parent context for equal labels and keep selection by stable ID.
   The outside row must be absent.
2. Submit each visible parent, exact name and matching expected ID to the
   adapter. Record successful admission and binding checks first. Then
   verify exactly two written bytes for each read, matching its row above.
3. Request `outside/Draft` with X under the original grant. Require
   refusal without a read, a destination disclosure or any changed
   output bytes.
4. Request `view/left/Draft` with expected ID R. Both files are in view
   and the basename is valid. Require identity-mismatch refusal before
   entering the byte provider. Initialize the output with sentinels and
   verify both zero provider calls and unchanged output.

Capture adapter decisions and provider-call counts independently of
payload equality. This is a proposed portable acceptance vector for a
read-only consumer. The current namespace fixture stores identities and
names, so it needs no payload storage or native access policy to continue
covering its part of the vector.

## Portable adapter ownership

An adapter selects an admitted parent and pins one live view for each
call. It keeps principal, grant, parent identity, and generation in the
owner's types. It projects each visible entry into a bounded row with
its stable ID, kind, and validated native-name bytes. Display labels
remain presentation data. A translation that cannot represent a name
exactly or distinguish two sibling keys must refuse that projection
before ordering. A cursor is scoped to the same parent, view and
generation. It conveys no access by itself.

| Caller | Translation and lifetime at the adapter boundary |
| --- | --- |
| Linux | Resolve the caller and parent under Linux access policy. Admit only names that can be projected without lossy byte conversion into the current [StorageName](../../packages/services/storage/src/format.rs#L28) UTF-8 contract. Keep credentials and any POSIX or SELinux decision at the owner. |
| Windows | Resolve the caller and parent under Windows access policy. Project an approved native name to the exact Storage byte key, refusing an unrepresentable or ambiguous projection. The byte comparator implies no Windows case folding or token policy. |
| Gigakernel | Keep capability admission with its owner and hand Storage a bounded view through an explicitly admitted service boundary. Only compile-only fixture objects exist in the proposed path. The kernel-side graph gains no Storage dependency. |
| UEFI | Borrow bounded read-only rows and scratch supplied by the boot owner. The isolated fixture accepts no firmware data and ignores its entry pointers. Rows used after ExitBootServices would need an explicitly retained lifetime and separate admission. |

The [ordering library](../../packages/libraries/gigafs-namespace-order/src/lib.rs#L11)
accepts one parent's borrowed occupied prefix, an optional exact byte key,
and equally sized caller-owned reference scratch. It rejects an occupied
length beyond capacity before modifying scratch, scans the occupied
prefix, and sorts the matching prefix in place. It supplies neither
grant checks nor byte reads. The [authorized Storage path](../../packages/services/storage/src/directory.rs#L1366)
checks ENUMERATE before looking at the cursor or output capacity. A
page limits row output and reports continuation. The fabricated read
fixture separately checks an exact two-byte fit and an atomic one-byte
short refusal after binding and identity checks. Its provider is local
fixture data, and normal Storage read admission remains separate.

| Evidence path | Exact selection |
| --- | --- |
| Ordering and pagination | Run `tests::bounded_native_order_preserves_the_adapters_row_identity` and `tests::fake_consumer_pages_native_ids_with_caller_owned_buffers` from the ordering library root. The first covers exact bytes and invalid occupied bounds. The second covers continuation and short output behavior at the fake caller boundary. |
| Hosted Storage grant and cursor | Use `directory::tests::authorized_typed_pages_check_grant_before_reading` and `directory::gigafs_nested::tests::parent_pages_match_whole_listing_and_track_only_their_parent` in the Storage harness. |
| Shared fabricated read | Run `fabricated_picker_reads_match_admitted_bindings` from [picker_read_fixture.rs](../../packages/libraries/gigafs-namespace-order/src/picker_read_fixture.rs#L117) on Windows and Debian. The same `matches_expected` function is selected by the two opt-in target roots. |
| Freestanding compile-only | The [MRML target mapping](../../packages/tools/mrml/src/main.rs#L3188) selects x86_64-unknown-none. Compile [native_picker_fixture.rs](../../packages/libraries/gigafs-namespace-order/src/native_picker_fixture.rs) as an object and inspect the retained fixture symbol. This requires no project extern or host runtime. |
| UEFI compile-and-inspect only | The same frontend selects x86_64-unknown-uefi. Link [efi_picker_fixture.rs](../../packages/libraries/gigafs-namespace-order/src/efi_picker_fixture.rs) directly against the target ordering archive. Its `efiapi` entry collects each admitted parent independently, then calls the shared capacity vector. It selects no hosted Storage or kernel archive. |

The existing fake consumer and shared read runner already cover the
portable handoff. Add another adapter fixture only when a real caller
supplies a new input shape or a distinct translation contract. The
current source sketches for UEFI and Gigakernel establish no native
policy or operational support.

## Proposed inventory handoff for read-only adapters

The isolated [EFI picker fixture](../../packages/libraries/gigafs-namespace-order/src/efi_picker_fixture.rs)
supplies fabricated sibling rows to byte ordering and a shared read
oracle. It has no Storage-owned directory view, descendant relation or
admission receipt. The existing linkage is sufficient for row ordering
and fixture reads. An inventory compile fixture that invents a tree or
substitutes precomputed counts would leave the actual handoff untested.

The smallest proposed owner-side Rust boundary is:

```rust
fn inventory_in_view(
    view: &AdmittedInventoryView<'_>,
    output: &mut [GigaFsDepthCounts],
) -> Result<GigaFsInventory, GigaFsModelError>;
```

This signature is a proposal. The view type would be internal to the
Storage owner and borrow the exact current admitted directory view for
one call. Its root and lifetime would come from existing owner admission,
with no caller constructor and no authority inferred from a name or ID.
A prerequisite is an owner policy that admits the entire counted subtree.
If only a subset is admitted, this proposal does not define filtered
counts. The owner must decline the request before exposing any rows or
counts. No new grant scope is proposed here.

The owner would retain identity, volume and descendant validation and
delegate to the existing
[`GigaFsNestedModel::inventory`](../../packages/services/storage/src/directory/gigafs_nested.rs#L522)
only for the admitted synthetic model. Direct children occupy the first
depth row, the selected root is excluded, and an empty subtree returns
`Written(0)`. Short output returns `Needed(rows)` without mutation.
Success changes only the written prefix. Errors leave output unchanged.
The proposed boundary exports neither traversal nor a directory handle
to the portable ordering crate.

### Inputs at the proposed adapter boundary

[Storage object IDs](../../packages/services/storage/src/identity.rs)
carry volume and local identity. [Storage names and kinds](../../packages/services/storage/src/lib.rs)
describe model rows without a host path. The portable ordering library
takes borrowed rows and caller scratch. It does not receive a principal,
access mask, mount handle, or policy record.

Storage already has an [authorized typed page operation](../../packages/services/storage/src/directory.rs#L1366)
that checks ENUMERATE before observing rows. The proposed inventory
handoff above would need its own admitted scope. A caller must supply a
request in an owner-selected view and bounded output. The owner binds the
view to its current identity and generation before exposing even the
required capacity. A stable ID or a page continuation alone supplies no
authority for another operation.

| Caller | What must come from the adapter or owner |
| --- | --- |
| Windows | The admitted caller and its Windows token context, exact parent/name projection, and an operation-specific decision under the Windows profile. Preserve the descriptor and ACL distinctions in the [permission contract](AUTHORIZATION.md). The picker label is presentation data; it supplies neither a SID nor a descriptor. |
| Linux | The admitted caller and its Linux identity mapping, exact parent/name projection, and operation-specific DAC and required SELinux decisions. Keep numeric identities, ACL records and security labels under that profile. A synthetic display alias cannot stand in for any of them. |
| Gigakernel | An admitted service route tied to the requesting principal and current view. Storage retains traversal and generation validation. The consumer supplies bounded result scratch through the reviewed route. |
| EFI | An admitted boot owner supplies a bounded read-only result and its lifetime before ExitBootServices. The consumer supplies or borrows bounded scratch for that lifetime. Any post-exit transport needs a separate owner and transfer contract. |

The published [hosted model example](../../packages/services/storage/examples/gigafs_in_memory.rs)
covers inventory sizing and stable-ID behavior with fabricated objects.
The published [Zstandard fixtures](../../packages/libraries/zstd-core/src/lib.rs)
cover byte passthrough and a bounded raw/RLE frame on hosted pins. The
codec's allocation-free decode takes a frame and caller scratch and
returns a written length on success. It can modify scratch before failure,
so a future owner that promises untouched caller output would stage
privately. The codec receives bytes and bounds, not namespace identity or
authority. These fixtures provide separate synthetic observations. The
four-target picker evidence above still defines the scope of freestanding
and EFI compilation and inspection.

Before staging an EFI compile fixture, identify the actual owner that
can construct the admitted view or deliver its bounded result. Then
exercise empty, exact-fit and short-buffer cases at that boundary and
verify unchanged output on refusal. Use the existing inventory tests
for depth and identity semantics. A future EFI compile check can prove
only linkage of the read-only consumer, with no device or firmware calls.

### Retry inventory by stable directory ID

Call `inventory_with_binding(directory, rows)` when a consumer needs the
current native binding and depth counts together. The result carries the
same stable directory ID, its current parent and native name, and the
existing `Needed` or `Written` inventory outcome. The volume root has no
parent binding. Retry a short result with the same stable ID and enough rows.
If the directory moved between calls, the retry reports its new binding
and recomputes the current rows. It does not resume an inventory snapshot.

The external `gigafs_in_memory` example demonstrates this retry after a
synthetic cross-parent move. Names are native model names. Guest paths and
accessible labels remain caller presentation concerns. This model query
does not change typed listing continuations or supply a platform grant.
Windows and Debian hosted checks cover this API. Gigakernel and EFI remain
design targets.

### Continuing inside a moved directory

A cross-parent directory move invalidates the source and destination parents'
continuations. A typed page walk inside the moved directory can continue
using that directory's stable ID and prior continuation while its children
remain unchanged. The directory's new parent and name do not change its
child order. This applies to an already-selected in-memory directory. A
caller resolving a view again must use its own current view selection.

The hosted test `typed_page_inside_moved_directory_keeps_its_position`
checks both parent refusals and the resumed child row. Its names are
synthetic native names. The test uses no guest path or display label as
lookup identity.

In the external combined workflow, obtain the required inventory row count and
retain the typed continuation for the selected directory. After moving the
directory, retry inventory by ID to obtain its new binding. Resume the interior
page with the same directory ID. A continuation for the old parent's changed
listing is stale and leaves the caller's page buffer untouched.

### Budgeting an inventory walk

Use `inventory_with_budget(directory, max_directories, rows)` to bound
directory expansions independently of depth-row capacity. The starting
directory counts as one expansion, even when it has no children. Initial
directory validation is separate. Each expanded directory scans at most
the configured entry capacity, and each child-directory lookup still
checks at most the configured directory capacity. Scratch retains the
model's fixed directory-sized arrays.

If the walk needs another expansion after the budget is exhausted, it
returns `InventoryBudgetExceeded` and leaves every row untouched.
`Needed` means the walk completed and the output slice was too short.
An exact budget can complete the walk, and success preserves the output
tail. The original `inventory` call allows the full configured directory
capacity. The hosted example demonstrates refusal, retry, and parity with
that original call.

### Retrying a budgeted inventory with its current binding

Use `inventory_with_binding_and_budget` when the caller needs both the
current native parent binding and a limit on subtree directory expansions.
One immutable model borrow covers the result. Binding lookup has its own
fixed model bound of D directory slots and D times N entry slots. It is
separate from the subtree expansion limit.

The external example probes with a small row buffer, retains the stable
directory ID, moves the directory, and retries. A zero expansion budget
returns `InventoryBudgetExceeded` and never reports `Needed`. After the caller
supplies sufficient budget and rows, the same ID reports its current parent
and current counts. Native names, guest path translation, and display labels
remain separate. Hosted no-default-feature Windows and Linux are the
developer test targets. Gigakernel and EFI remain unverified design targets.
