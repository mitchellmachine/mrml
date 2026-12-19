# Verified local mirror ingestion

## Static maintenance inspection

Start with the narrowest read that answers the question. The counts command
and the developer preflight work with local inputs. The configured mirror
checks read the selected export. None of these observations changes the
active pointer or starts a listener.

| Question | Use | What it can read |
| --- | --- | --- |
| Do the declared bounds fit? | [`mirror-intake-preflight`](#read-only-intake-preflight) | Arguments only. Exit 0 reports a logical fit and `backing=unverified`. Omitted scratch limits skip the corresponding comparisons. |
| Did the supplied inventories or HEAD change? | [`mirror-ref-counts-v1`](#compare-two-exported-ref-inventories) | Four bounded local text inputs, two refs files and two HEAD files. The help path opens none. Every comparison is `input=unverified` and opens no pack or repository. |
| What does the supplied HEAD say? | [mirror-head-inventory-v1](#inspect-supplied-head-metadata) | One bounded ref file and an optional HEAD file. Every observation is unverified and object availability is unchecked. |
| What HEAD and scratch capacity did the caller declare together? | [mrml-gitd mirror-intake-preview](#preview-head-and-scratch-capacity-together) | Inline metadata and numeric arguments only. The record keeps selection, objects and backing unchecked or unverified. |
| What does the configured pointer select? | `mirror-status CONFIG` | The catalog, pointer, and layout metadata. SHA-1 parses the pack listing. SHA-256 checks repository config and the pack directory. Neither branch reads pack payloads or verifies snapshot admission. |
| Does the selected snapshot pass admission now? | `mirror-check CONFIG`, including `--probe-v1`, `--metadata-v1` and `--compare-v1` | The catalog, selected export, retained proof and stored ref graph. Graph validation can open pack indexes and object data. Keep this outside a metadata-only inspection. |

The source paths are the [hosted dispatch](../../../packages/services/gitd/src/main.rs),
[developer preflight](../../../packages/services/gitd/tests/mirror_intake_preflight.rs),
[mirror reader](../../../packages/services/gitd/src/mirror_read.rs), and
[repository reader](../../../packages/tools/git/src/repository.rs).
`recovery-status` is a separate journal inspection for admitted writable
repositories. It also validates the configured mirror, which can reach
the object graph when the optional commit policy is enabled.

### Capacity observations and owner leases

Keep a preflight `limit` with its units and origin. The developer preflight
uses caller declarations, including any supplied scratch bytes and file
slots. The distinct writable receive path samples available blocks times
fragment size with `statvfs` on its quarantine path. Its byte guard compares
that sample to a peak-space forecast plus the configured minimum free
space. `PushDiskReservation` is the checked forecast returned by that
comparison. The sample can change as other writers use the filesystem.
This path neither reserves inode slots nor establishes capacity for a
mirror export. See the [receive observation](../../../packages/services/gitd/src/production_receive.rs)
and [quarantine forecast](../../../packages/tools/git/src/quarantine.rs).

An enforceable lease requires an authenticated storage owner to hold both
bytes and inodes on the actual backing filesystem. The owner binds the
hold to the exact export capability, expected selection, proposed
generation and statement digest. It covers the candidate, retained
generations, and recovery headroom through the authorized window.
The [owner handoff](#storage-owner-handoff) describes the request and proof.
An observed free-space sample, an exact declared fit, and a successful
post-reboot selection check each leave this owner obligation open.

### Decide what the preflight evidence supports

Keep the raw record and its input identity together. Treat each result as
evidence for the decision in its row.

| Evidence | Decision with that evidence | Evidence needed to go further |
| --- | --- | --- |
| Candidate pack, refs and HEAD digests, or a byte-exact synthetic receipt | Check that the reviewed bytes match the intended statement or known fixture. A mismatch calls for a fresh comparison. | For publication, require the publisher signature for the exact statement and the configured commit policy where applicable. A digest identifies bytes. |
| Supplied local refs and HEAD | Compare named rows, exact tip IDs and HEAD within the supplied scope. Keep a filtered inventory's scope with the result. | To establish the active selection, authenticate the configured export and its retained proof. Ref rows alone leave object availability unchecked. |
| Logical scratch estimate, synthetic measurement, or a supplied free-space sample | Refuse a known shortfall, seek missing bounds, or record that declared bytes and slots fit. Record a free-space sample with its filesystem, time and units. | The storage owner must hold actual bytes and inodes for the exact export. A sample can change and logical scratch excludes separate metadata, retention and recovery obligations. |
| Matching plan generations and positive declared margins | Record a consistent declaration. An explicit denial still blocks the plan. Keep `backing=unverified` and `admission=not-assessed`. | Require independent authority for staging and publication. Preview has no permission-grant operand. |
| Authenticated review of the currently selected snapshot | Record the generation and statement digest observed for that export. A changed generation requires a fresh plan and owner decision. | Bind a live hold to the authenticated export and prior selection, proposed generation and exact statement. The observation supplies no hold or durability proof. |
| Proposed staging or promotion | Prepare the exact request and keep it separate from the write decision. | Before the first write, require owner-held capacity for the candidate, retained generations and recovery through the authorized window, plus the applicable publication approvals. Recheck the selection and hold under the publisher lock. |
| Selection visible after uncertain publication | Record the authenticated selection or its unavailability. Preserve the attempt diagnostic. | Keep applicable holds until the owner reconciles the durable state and explicitly authorizes release for the exact attempt and reservation. |

The released publisher has no deployed storage-owner lease provider. Without separately authenticated owner evidence, stop at the offline handoff.

For the detailed gates, see [fixture receipt verification](#verify-a-saved-fixture-receipt),
[the plan readout](#check-whether-the-declared-plan-still-matches),
[storage-owner handoff](#storage-owner-handoff) and
[readouts after an uncertain publication](#readouts-after-an-uncertain-publication).

### Handoff for an offline check

Send the coordinator the exact signed base and candidate tree, pinned
host and compiler, linked provider identities, and one exact selector or
argument vector using disposable synthetic input. Include expected exit
code, stdout bytes, stderr, before and after input hashes, and expected
directory contents. Retain existing results when selected inputs and
provider identities match. Keep pack access, storage credentials, live
traffic, and the hosted timeout fixture outside this handoff.

## Configure a verified mirror

Configure one of `sha1_mirror=OWNER/REPOSITORY|ABSOLUTE_EXPORT_ROOT` or
`sha256_mirror=OWNER/REPOSITORY|ABSOLUTE_EXPORT_ROOT` and set
`mirror_key_sha256=HEX` in Gitd's trusted configuration.
Existing SHA-1 configurations can keep `sha1_mirror_key_sha256=HEX`. The repository
must already appear in the authenticated server catalog. Pre-create the export as a canonical directory. The export must be
separate from the normal Gitd writable roots. Keep filesystem write access to
the export with the publisher and give the hosted reader a read-only view.
The key pin is SHA-256 over the exact armored OpenPGP v6 public-key file.
The command uses the existing Gitd public-file ownership and 0444 mode checks
for that input. Key material and artifacts are local to this publisher.

`mrml-gitd mirror-ingest CONFIG GENERATION PACK REFS HEAD KEY SIGNATURE` reads
a bounded pack in the configured object format and canonical LF-terminated input files. REFS uses sorted
`refs/... OBJECT_ID` lines, and HEAD is the single full branch name followed
by LF. The detached OpenPGP v6 signature covers these ASCII bytes with final LF:

    MRML Gitd SHA-1 snapshot v1
    repository=OWNER/REPOSITORY
    generation=DECIMAL
    pack-sha256=LOWERCASE_HEX
    refs-sha256=LOWERCASE_HEX
    head-sha256=LOWERCASE_HEX

For SHA-256, use `MRML Gitd SHA-256 snapshot v1` as the first line.
This format-specific line is covered by the signature.
Each digest covers the complete original file bytes. Generation must advance.
The publisher verifies the statement before staging, validates the complete selected ref and object graph
independently of the statement signature, and synchronizes the immutable generation before selecting it. The
signature attests the snapshot inputs as a unit. Individual commit signatures
remain as original object bytes. The publisher statement is separate from
verification of a repository's P-521 commit-signing history.

`mrml-gitd mirror-status CONFIG` reports the selected generation or `none`
for an uninitialized store. Use `mirror-check` to verify snapshot admission. A signature failure leaves the existing
pointer intact. A failed validator may leave a private candidate that requires
a fresh generation number. Retain published snapshots for readers using
generation-specific URLs. SHA-1 uses the existing static serving profile.
SHA-256 uses Smart Git protocol v2. Its stable discovery URL redirects to the
selected generation. The generation URL serves capability discovery, ls-refs,
and fetch from the retained read-only snapshot. Each request requires a current
repository-scoped read token. The mirror exposes only upload-pack operations
and cannot be admitted as a writable repository.

Generation checks after restart use `mrml-gitd mirror-check CONFIG`.
This opens the atomically selected snapshot in a fresh process and verifies
its retained detached snapshot signature against the configured public-key
pin. It compares the signed ref inventory and symbolic HEAD to the stored
repository and checks the selected object graph. It prints the generation,
branch and full tip object ID. The check opens no listener and does not
promote, repair or roll back a snapshot. A publisher may leave incomplete
candidate directories; the command reads only the active generation.
A concurrent change to the selected generation requires rerunning the check.

For a release gate, run `mrml-gitd mirror-check CONFIG --expect GENERATION HEAD TIP`.
Supply the independently reviewed canonical decimal generation, full symbolic
branch name and lowercase tip object ID. Use 40 hex digits for SHA-1 or 64
for SHA-256, according to the trusted configuration. The command
checks all three against the same authenticated selection. If any differ,
it exits unsuccessfully without a success record. A publisher may still
advance after the check returns.

A readiness probe can run `mrml-gitd mirror-check CONFIG --probe-v1`, with
optional `--expect GENERATION HEAD TIP` after `--probe-v1`. It emits one
LF-terminated, space-delimited ASCII record on stdout and leaves stderr
empty for the outcomes below. Split each field at its first equals sign.
The canonical branch has no whitespace and is at most 1,024 bytes. A
probe should require both exit 0 and a ready record.

| Exit | Stdout |
| --- | --- |
| 0 | `mirror-check-v1 result=ready generation=DECIMAL head=FULL_BRANCH tip=HEX` |
| 1 | `mirror-check-v1 result=unavailable` |
| 2 | `mirror-check-v1 result=expectation-mismatch` |
| 64 | `mirror-check-v1 result=usage` |

Unavailable covers absent selection, configuration or catalog problems,
a changing selection, and failed snapshot or receipt verification. The
expectation outcome requires a successfully authenticated selection. Failure
records contain only the result code. The probe checks the selection
without changing the active pointer or its admission receipt.

### Interpreting HEAD in a mirror check

A verified mirror selection has a symbolic HEAD that names a branch in
its signed ref inventory. The input HEAD file contains the full branch
name followed by LF. In the installed export, `.git/HEAD` contains
`ref: ` followed by that branch name and LF. The reported `head` is the
full branch name and `tip` is the object ID of its signed ref row. A
client checkout can have a detached HEAD independently of the export.

A retained export with a detached HEAD cannot pass admission, even if
its object ID equals a signed branch tip. The plain check fails.
`--probe-v1`, `--metadata-v1`, and `--compare-v1` return
`result=unavailable` (exit 1) when they cannot authenticate the selection.
That outcome covers other failed reads too. Preserve the export for
inspection. A generation shown by `mirror-status` still describes the
pointer and layout only.

The plain result is text. The versioned modes use space-delimited
key/value records. There is no JSON mode. Read the `head` and `tip` from
the same successful record. Even if two branches resolve to the same
tip, the branch name and the signed statement digest can differ. The
metadata record carries `durability=unknown` and
`capacity-release=not-authorized`.

### Inspect supplied HEAD metadata

Use the hosted Gitd CLI with a local ref inventory and optional HEAD file:

    mrml-gitd mirror-head-inventory-v1 sha256 refs.txt HEAD

Supply sorted canonical ref rows using the selected `sha1` or `sha256` format.
An empty refs file supplies no rows. For symbolic HEAD, supply a full branch
name or a Git HEAD line beginning with `ref: `. For detached HEAD, supply a
full lowercase object ID. End a supplied HEAD line with LF.

| `head_state` | What the supplied files describe |
| --- | --- |
| `symbolic-declared` | The named branch has a ref row. `head` and `tip` show its declared name and object ID. |
| `symbolic-no-ref-row` | The named branch has no row in this inventory. `head` shows the branch. |
| `detached` | The HEAD line contains an object ID, reported as `tip`. |
| `absent` | The caller omitted the HEAD argument. |

Each row above returns `result=ok input=unverified object=unchecked` and
exit 0. An unreadable, oversized, empty or invalid supplied HEAD file
returns `result=invalid-input` and exit 2, as does an unreadable or invalid
ref inventory. Invalid arguments return `result=usage` and exit 64.
The diagnostic reads only the named files. Object availability and
publication eligibility still require the existing mirror admission check.

Add `--show-ref-count` before the format to distinguish a missing symbolic
target in a nonempty capture from an empty capture:

    mrml-gitd mirror-head-inventory-v1 --show-ref-count sha256 refs.txt HEAD

| Result | Meaning |
| --- | --- |
| Exit 0, `symbolic-no-ref-row` with `ref_rows` greater than zero | Other rows are present in the supplied capture, and the named HEAD branch has no row. |
| Exit 0, `symbolic-no-ref-row ref_rows=0` | The supplied inventory has zero rows and names a symbolic branch. A stock unborn HEAD is one example. |
| Exit 2, `invalid-input` with no `ref_rows` | The input could not be read or validated. |

The optional field follows the existing success fields and counts the
supplied canonical rows. A capture can be filtered or incomplete. Object
availability remains unchecked, backing unverified, and admission unassessed.

To inspect a newly initialized local repository, capture its ref rows in a
file and save its symbolic HEAD line separately. Keep the refs file even when
it has zero bytes. With an unborn `refs/heads/main`, the supplied files report
`symbolic-no-ref-row` and exit 0. A missing refs file gives `invalid-input`
and exit 2. Capture the files again after the first commit creates the branch.
The same HEAD line now gives `symbolic-declared` and the declared tip. Both
successful reads leave the input unverified and the object unchecked.

Use this diagnostic on each capture for the first-ref transition.
[`mirror-ref-counts-v1`](#compare-two-exported-ref-inventories) requires the
HEAD branch to have a row in both inventories. When an empty inventory
has a valid symbolic HEAD, the comparison exits 2 with no stdout and points
to `mirror-head-inventory-v1` on stderr. These captures leave backing
unverified and admission unassessed.

#### Check a fresh repository through its first ref move

Use a new disposable stock Git repository for each format. Keep its data
outside the capture directory. Capture the raw HEAD once and the ref rows
before the first commit, after the first commit, and after its child commit.
The following example uses a POSIX shell, including Git Bash on Windows.
Repeat with `format=sha256` in the same scratch directory.

    format=sha1
    mkdir -p "captures/$format" empty-template
    git init --initial-branch=main --object-format="$format" --template=empty-template "fixture-$format"
    git -C "fixture-$format" for-each-ref --sort=refname --format='%(refname) %(objectname)' >"captures/$format/unborn.refs"
    cp "fixture-$format/.git/HEAD" "captures/$format/stock.HEAD"
    git -C "fixture-$format" symbolic-ref HEAD >"captures/$format/symbolic.HEAD"
    git -C "fixture-$format" -c user.name='Gitd fixture' -c user.email=fixture@example.invalid -c commit.gpgsign=false commit --allow-empty -m first
    git -C "fixture-$format" for-each-ref --sort=refname --format='%(refname) %(objectname)' >"captures/$format/first.refs"
    git -C "fixture-$format" -c user.name='Gitd fixture' -c user.email=fixture@example.invalid -c commit.gpgsign=false commit --allow-empty -m next
    git -C "fixture-$format" for-each-ref --sort=refname --format='%(refname) %(objectname)' >"captures/$format/moved.refs"

Keep the five LF captures for each format together. On Linux, build the
two executables in the [local CLI fixture flow](#compare-two-exported-ref-inventories).
Then build the [standalone summary](#summarize-captured-reports-offline) with
the pinned compiler and run the selector from the workspace root. Replace the
last argument with the absolute capture directory containing `sha1` and
`sha256`.

    rustc --edition 2024 -D warnings packages/services/gitd/tests/mirror_readout_summary_example.rs -o target/mirror-readout-summary
    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --first-ref-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The fixture exits 0 when its checks pass. The exit codes below are for
the commands it checks.

| Capture or comparison | Expected result |
| --- | --- |
| Inspect before the first commit | Exit 0, `symbolic-no-ref-row`. |
| Inspect the first and later commits | Exit 0, `symbolic-declared` with a different tip in each capture. |
| Compare the unborn and first captures | Exit 2 and empty stdout. The stderr hint points to the HEAD inspector. The summary reads the empty stdout as `inventory_input=missing`. |
| Compare the first and later captures | Exit 0, one moved ref, and unchanged symbolic HEAD. The summary reports `inventory_input=reported`. |
| Supply a missing refs file | Exit 2, `invalid-input` in the inspector and `invalid-previous` in the counts command. The summary of the counts record reports `inventory_input=unavailable`. |

Supply only stdout to the summary. The fixture rechecks the original capture
bytes after the reads. Object availability stays unchecked, backing unverified,
and admission unassessed.

#### Check a saved inventory after its HEAD branch disappears

For the offline fixture, use a fresh disposable stock Git repository with
one commit on `main` for each object format. Create `topic` at the same tip,
capture both rows as `previous.refs`, and save the raw and canonical symbolic
HEAD as `stock.HEAD` and `symbolic.HEAD`. In that disposable repository only,
delete `refs/heads/main` without changing HEAD, then capture the remaining
`topic` row as `remaining.refs`. Keep the four files in each of the `sha1`
and `sha256` capture directories. Use the same compiled tools as the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move):

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --lost-head-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The inspector reports `symbolic-no-ref-row` (exit 0) for the inventory
with the surviving topic row. Comparing it to the previous inventory
reports `invalid-candidate` (exit 2), and the summary reports
`inventory_input=unavailable`. With a missing refs file, the inspector
reports `invalid-input` (exit 2). Re-inspecting the saved previous
inventory still reports the original declared tip. Comparing that capture
with itself reports two unchanged rows, and the summary reports
`inventory_input=reported`. The fixture checks that all supplied files and
their directory entries stay intact. Object availability stays unchecked,
backing unverified, and admission unassessed.

#### Check a detached HEAD while its former branch moves

In a fresh disposable stock Git repository for each format, create a
commit on `main` and save the one-row inventory as `previous.refs`. Save
the canonical `git symbolic-ref HEAD` output as `symbolic.HEAD`. Detach
HEAD at that commit, create a child commit, and retain its exact object ID.
Move only `refs/heads/main` to the child, then capture the sorted inventory
as `moved.refs` and the raw detached HEAD as `detached.HEAD`. Keep the four
files for each format together under `sha1` and `sha256`. For the comparison
control, reattach the scratch repository to `main` explicitly and confirm
the symbolic HEAD line matches the saved `symbolic.HEAD`.

Run the same Linux fixture and summary binaries from the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move)
with the new capture directory.

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --detached-head-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The inspector reports `detached` (exit 0) with the original commit ID,
even though the main ref row points to its child. A missing refs file
returns `invalid-input` (exit 2). The comparator refuses the detached
candidate as `invalid-candidate` (exit 2), which the summary reports as
`inventory_input=unavailable`. With the separately captured symbolic HEAD
declaration, comparing the same two ref inventories reports one moved ref
and unchanged symbolic HEAD (exit 0). The fixture preserves both captures.
The inspector leaves object availability unchecked, and the summary
leaves backing unverified and admission unassessed.

#### Count non-HEAD branch creation and deletion

Use an isolated stock Git repository with one commit on `main` per object
format. With HEAD still on `main`, create `old` at its tip. Save the sorted
stock ref inventory as `previous.refs` and the `git symbolic-ref HEAD` output
as `symbolic.HEAD`. Create `new` at the same tip and save `created.refs`.
Delete `old` in the disposable repository and save `deleted.refs`. Keep each
set of four captures in its `sha1` or `sha256` directory.

Use the Linux fixture and portable summary from the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move).

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --branch-changes-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The fixture checks the creation and deletion independently, then compares the
first and last inventories. Every comparison exits 0 and reports
`moved=0` and `head_changed=false`. The endpoint comparison has two rows
on both sides, with one added and one removed. The summary reports changed
refs and unchanged HEAD. The fixture verifies that the saved captures stay
byte-identical. These are local inventory declarations, with backing
unverified and admission unassessed.

#### Compare loose and packed ref captures

In a fresh disposable stock Git repository using the files ref format, create
three loose branches, `main`, `topic/review` and `topic/sibling`. Set symbolic
HEAD to `refs/heads/topic/review`. Save the sorted
`git for-each-ref --sort=refname --format='%(refname) %(objectname)'` output
as `loose.refs` and the output of `git symbolic-ref HEAD` as `loose.HEAD`.
Run `git pack-refs --all` in the disposable repository and save the same
two commands' output as `packed.refs` and `packed.HEAD`. Check that
`packed-refs` now contains the three names and the loose ref files are gone.
Keep the four captures in each of the `sha1` and `sha256` directories.

Use the Linux fixture and portable summary from the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move).

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --ref-repack-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The nested ref names, their exact declared tips, and the symbolic HEAD
survive this layout change. The inspector reports the same nested HEAD tip
for both captures. The counts report exits 0 with zero additions, moves,
or removals and `unchanged=3 head_changed=false`. The summary also reports
unchanged refs and HEAD. Use the flattened stock inventories as inputs.
The counts report describes those declarations. The stock filesystem checks
establish the fixture's ref layout. Object availability stays unchecked,
backing unverified, and admission unassessed.

#### Compare a mixed change with an unchanged nested ref

In a disposable stock Git repository, start with `main`, `old`, and
`topic/keep` at the same commit. With HEAD on `main`, save the sorted
`git for-each-ref --sort=refname --format='%(refname) %(objectname)'` output
as `previous.refs` and `git symbolic-ref HEAD` output as `symbolic.HEAD`.
Advance `main` by one child commit, create `new` at the child, and delete
`old`. Save the sorted rows as `candidate.refs`. Keep the three captures in
each of the `sha1` and `sha256` directories.

Use the Linux fixture and summary from the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move).

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --mixed-branches-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The fixture checks the comparator's typed ref names and tips against the
stock captures. The counts-only CLI reports one added, one moved, one
removed, and one unchanged ref. The summary reports a changed inventory
and unchanged symbolic HEAD. The fixture rechecks the capture bytes after
the reads. Association and objects remain unchecked, backing unverified,
and admission unassessed.

#### Distinguish a symbolic HEAD switch from a branch advance

In a disposable stock Git repository for each object format, put `main`
and `topic` at distinct commits and point HEAD at `main`. Save the sorted
`git for-each-ref --sort=refname --format='%(refname) %(objectname)'` output
as `before.refs` and `git symbolic-ref HEAD` as `main.HEAD`. Point HEAD at
the existing `topic` branch without moving either ref. Save the same two
readouts as `switched.refs` and `topic.HEAD`. Advance only `topic` to a new
child commit while HEAD still names it, and save `advanced.refs`. Keep the
five files in each of the `sha1` and `sha256` directories.

Use the Linux fixture and summary from the
[first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move).

    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd" \
      --head-contrast-smoke "$PWD/target/mirror-readout-summary" /absolute/scratch/captures

The target switch reports `moved=0 unchanged=2 head_changed=true`.
The branch advance reports `moved=1 unchanged=1 head_changed=false`.
Both report zero additions and removals. The summary distinguishes changed
HEAD with unchanged refs from changed refs with unchanged HEAD. The
inspector reports the declared branch name and tip at each step, and
object availability stays unchecked. The fixture preserves the capture
bytes. Backing remains unverified and admission unassessed.

### Record metadata from a verified selection

Run `mrml-gitd mirror-check CONFIG --metadata-v1` before handing the
selection to a client. This uses the same catalog, signature, current
commit policy, ref graph and selection recheck as the readiness probe.
It may read installed object data. A successful check prints one
LF-terminated record and exits 0.

    mirror-metadata-v1 result=verified repository=OWNER/REPOSITORY object_format=FORMAT generation=DECIMAL head=FULL_BRANCH tip=HEX statement_sha256=HEX durability=unknown capacity-release=not-authorized

Compare `statement_sha256` with the SHA-256 of the independently reviewed
snapshot statement, including its final LF. The field hashes the exact
statement bytes used for the successful check. It can distinguish two
statements even when generation, HEAD and tip agree. It does not hash the
original pack again. The existing `--probe-v1 --expect` remains the
gate for checking the full expected generation, HEAD and tip tuple.

Exit 1 prints `mirror-metadata-v1 result=unavailable` when the check cannot
authenticate a stable selection. Extra arguments produce
`mirror-metadata-v1 result=usage` and exit 64 before configuration access.
Neither outcome emits partial metadata. The readout leaves owner
reconciliation, durability and retention decisions to their existing
boundaries. See [mirror lifecycle evidence](#mirror-lifecycle-evidence).

After reboot, signature verification still needs a usable system clock
and enforces the retained signature's expiration. When SHA-256 P-521
policy is configured, the probe also needs the configured frontier key
and the selected snapshot's valid admission receipt. Missing or invalid
prerequisites yield `unavailable`. An authenticated observation gives
the selection visible to that read, with durability still unresolved.

After an uncertain publication, use one
`mrml-gitd mirror-check CONFIG --compare-v1 PREVIOUS CANDIDATE` invocation
to compare two independently recorded, canonical nonzero generations.
The candidate must be greater than the previous generation. This
diagnostic uses the same admission check as `--probe-v1` and observes the
configured repository once. `mirror-status` alone does not establish admission.

| Exit | `mirror-compare-v1` result | Meaning |
| --- | --- | --- |
| 0 | `previous` | The authenticated observation matched PREVIOUS. |
| 0 | `candidate` | The authenticated observation matched CANDIDATE. |
| 2 | `other` | Another generation passed admission. |
| 1 | `unavailable` | No authenticated observation was obtained. |
| 64 | `usage` | Two valid ordered generations are required. |

For `previous`, `candidate`, and `other`, the record includes the observed
`generation`. Every observation record carries `durability=unknown` and
`capacity-release=not-authorized`. Exit 0 means a match at the time of
the read. Continue to use `--probe-v1 --expect GENERATION HEAD TIP` where
the gate requires the full expected tuple.

For a self-contained comparison record, add `--show-expected`:

    mrml-gitd mirror-check CONFIG --compare-v1 2 5 --show-expected

The record includes `expected_previous_generation=2` and
`expected_candidate_generation=5` even when the selection is unavailable.
These two values come from the caller. The `generation` field comes from
the authenticated read and appears with `selection=authenticated`. If
admission produces no observation, the record carries
`selection=unavailable` and omits `generation`. The option uses the same
single admission check and exit codes.

After a failed final directory sync, the storage owner must retain both
possibly selected generations and their reserved bytes and inode slots
until recovery is reconciled. The decision requires an authenticated
reopen of the exact export and generation, owner evidence that the
selected pointer and its directory are durably reconciled on the backing
filesystem, and an owner-issued release covering the same export,
generation, and reservation. The observation above supplies only the
read result. It does not authorize a retry, deletion, or capacity release.

The in-memory ref-scope fixture checks the local inventory boundary in both
object formats. It feeds sorted literal `REFNAME FULL_OBJECT_ID` rows and a
separate LF-terminated symbolic HEAD into Gitd's existing parser, then checks
the complete statement against an independently calculated digest. A narrower
report, a tag target substituted for its tag object, and a different valid
HEAD may each parse successfully while describing different statement bytes.
The caller still needs the authorized complete inventory for the intended
snapshot and its existing publisher signature. Empty input or a filter that
drops HEAD cannot describe an admissible mirror. A ref report supplies no
evidence about storage ownership or capacity.

### Comparing two supplied inventories

The read-only Rust API `compare_snapshot_inventories` accepts two canonical
snapshot inventories and the exact expected repository, object format and
ordered, nonzero generations. Each inventory includes its own symbolic HEAD.
The report counts added, moved, removed and unchanged refs. Changed rows are
ordered by literal ref name. A move means the exact object ID changed. The two
symbolic HEADs are reported separately, so a HEAD-only change can have no
changed ref rows. The parser limits each input to 1 MiB of ref rows. The
combined input row count bounds both the counts and the output.

An unchanged inventory gives an empty change list. An empty inventory or an
inventory missing its symbolic HEAD branch fails validation. Empty and
unchanged results do not supply object reachability or pack work estimates.
The comparison uses only supplied identities and bytes. Publication still
requires the authenticated publisher statement, the existing commit policy
where configured, and independent storage-owner evidence for the exact
export, generation and reservation.

### Compare two exported ref inventories

Run the counts-only report on two caller-supplied exports:

    mrml-gitd mirror-ref-counts-v1 REPOSITORY FORMAT PREVIOUS CANDIDATE PREVIOUS_REFS PREVIOUS_HEAD CANDIDATE_REFS CANDIDATE_HEAD

Use the same repository label and object format for both exports. Formats are
`sha1` and `sha256`. Generations are positive canonical decimals in ascending
order. Use the canonical sorted `refs.txt` and LF-terminated symbolic HEAD files
from each export. Each supplied file must be a regular file. Each refs file is
limited to 1 MiB and each HEAD file to 1 KiB. Run
`mrml-gitd mirror-ref-counts-v1 --help` for a local summary without opening
inventory files. An empty file is invalid because it lacks the HEAD branch.

On a successful comparison, the command prints one `mirror-ref-counts-v1` line
with `result=ok`, the format and generations, accepted row totals `previous_refs` and
`candidate_refs`, `added`, `moved`, `removed`, `unchanged`, and
`head_changed`. Identical refs can still report a symbolic HEAD change.
Exit 2 reports `invalid-previous` or `invalid-candidate` for unreadable or
invalid inventory files. For an empty inventory with a valid symbolic HEAD,
exit 2 instead leaves stdout empty and suggests the
[HEAD diagnostic](#inspect-supplied-head-metadata) on stderr.
Exit 64 reports `usage` for invalid arguments.
Every result record includes `input=unverified`. The comparison opens only the four
supplied input files and grants no storage lease or publication authority.

To check a particular ref, place `--show-ref FULL_REF` before `REPOSITORY`.
A successful record adds `ref`, `previous_has_ref` and `candidate_has_ref`.
These fields describe exact name membership in the supplied files. Equal
row totals can still describe different selections. A missing name can be
due to local filtering. Completeness and publication require separate proof.
Split each record field at its first equals sign.

The published fixtures separate two cases. The portable same-tip rename
from `refs/heads/main` to `refs/heads/trunk` counts one addition and one
removal, with no move. The CLI's `--head-only` fixture keeps four ref rows
identical and moves HEAD from `refs/heads/main` to `refs/heads/early`.
It reports `added=0 moved=0 removed=0 unchanged=4 head_changed=true`
in each object format. With those same inputs, `--show-ref refs/heads/early`
would report presence on both sides because the branch was already listed.
Membership alone cannot identify the branch that HEAD selects or establish
the corresponding tip. Use the supplied HEAD files for the former and
the matching inventory row for the latter. All results remain unverified.

Run the offline CLI fixture on Linux from the workspace root with the pinned
native compiler:

    mrml build org.mrml.service.gitd --target linux --release
    mrml build org.mrml.test.gitd-offline-intake --target linux --release
    target/mrml-native/linux/release/mrml-gitd-ref-counts-fixture \
      "$PWD/target/mrml-native/linux/release/mrml-gitd"

The fixture uses the same stock-derived SHA-1 and SHA-256 inventories as the
portable count test. It checks ten exit codes and byte-exact output records
in a private temporary directory, including both legacy usage records.
To run the HEAD, counts, and summary sequence on captures from a fresh
repository, follow [the first-ref workflow](#check-a-fresh-repository-through-its-first-ref-move)
and run the same fixture with `--first-ref-smoke`.

Mirror ingestion takes local signed snapshot artifacts. A scoped HTTPS
credential authenticates to a Git server. Network authorization and snapshot
provenance are independent. Keep any future Tor-scoped acquisition outside
the hosted reader and use the shared authenticated upload-pack session once
Network can issue a destination-scoped grant for the mirror publisher.
Acquisition requires that grant and uses only its Tor scope.

New ingests retain the public armored key and detached signature alongside
the signed manifest before publication. Older snapshots can still be opened
using the existing reader and status command. An older snapshot without these
sidecars cannot complete the offline proof check. The next verified ingest
of a fresh generation records them without changing the Git objects.


## Read-only intake preflight

Build the developer-only `mirror_intake_preflight_model.rs` and
`mirror_intake_preflight.rs` in `packages/services/gitd/tests` with the pinned
native compiler. First build `org.mrml.tool.git` with
`mrml build org.mrml.tool.git --target linux --release`, or the corresponding
`windows` target. Pass `--edition 2024 -C panic=abort`,
`-L dependency=GIT_RELEASE_DIR`, and
`--extern mrml_git=GIT_RELEASE_DIR/libmrml_git.rlib` to both compilations.
Build the model as `--crate-type rlib --crate-name mrml_gitd_offline_preflight`
and pass that library with `--extern mrml_gitd_offline_preflight=MODEL_RLIB`
when building the CLI. Use the native target and linker from the Git build.
Keep both artifacts outside the Gitd release bundle.

Run the CLI with:

    mirror-intake-preflight [--output structured] [--all-deficits] [--scratch-margin] \
      [--generations EXPECTED_ACTIVE PROPOSED] \
      FORMAT PACK_BYTES DECODED_BYTES OBJECTS LARGEST_OBJECT \
      DECODER_WORK_UPPER STATIC_INDEX_EXPANDED_UPPER [SCRATCH_BYTES SCRATCH_FILE_SLOTS]

Use `sha1` or `sha256` and decimal byte and object counts. Use `unknown` when
the decoder work upper bound is unavailable. It must include delta processing.
For SHA-1 packs carrying the empty tree, supply a separate static-index charge
upper bound that includes inflated delta programs and reconstructed objects.
Use `unused` when the second parser is known to be unnecessary, including
SHA-256. Use `unknown` if the SHA-1 requirement or its bound is unresolved.

The command takes declarations as arguments and prints one
`mirror-intake-preflight-v1` record before any repository or storage operation.
It reports required logical scratch bytes and object-file slots, decoder work
floor and upper bound, and the static-index charge alongside their limits.
Optional capacity numbers compare declared scratch space with those needs.
Exit 0 means within the logical limits. Exit 2 reports the first exceeded
budget, exit 3 means an applicable bound is unknown, and exit 64 means the
declarations could not be evaluated. Every record reports `backing=unverified`.
The command consumes no pack, configuration, repository path, or credentials.

Use the optional leading generation pair to label the estimate with the
expected active generation and the proposed generation. Use canonical nonzero
decimal generations with PROPOSED greater than EXPECTED_ACTIVE, or none
for an expected initial publication. The report adds generations=declared,
expected_active_generation, and proposed_generation when the pair is
supplied. These labels come from the caller. The command reads no export
metadata, verifies no active generation, and acquires no storage reservation.

For example, label a logical estimate for an expected generation of 41 and a
proposed generation of 44:

    mirror-intake-preflight --generations 41 44 sha256 128 64 4 32 320 unused 68 4

The report includes generations=declared, expected_active_generation=41,
proposed_generation=44, and backing=unverified.

For automation, put --output structured before the other arguments:

    mirror-intake-preflight --output structured --generations 41 44 \
      sha256 128 64 4 32 320 unused 68 4

The record starts with mirror-intake-preflight-v1, followed by pipe-delimited
name=value fields. It carries the same field names, values, and exit status
as the default text report. Split each field at its first equals sign and
read it by name. For this estimate the record includes
scratch_bytes=68 and scratch_file_slots=4, the declared generations 41 and
44, and backing=unverified. The default text output is unchanged.

To see every known logical deficit in one report, put `--all-deficits` after
`--output structured` if supplied and before the generation and budget
arguments. For example:

    mirror-intake-preflight --all-deficits sha256 128 64 4 32 320 unused 67 3

This adds `deficits=scratch-bytes:68:67,scratch-slots:4:3`. Each entry gives
`budget:required:limit` in that budget's units and follows the first-blocker
order. A decoder deficit with `decoder_work_upper=unknown` means the computed
floor alone exceeds the limit. `deficits=none` means none can be shown from
the declarations. Unknown bounds remain unknown, so the result can still be
indeterminate. The first exceeded budget and exit codes stay the same.
For a sizing-only estimate, omit both scratch-capacity arguments:

    mirror-intake-preflight --output structured --all-deficits sha256 128 64 4 32 320 unused

This example exits 0 with `result=within-logical-limits` and `deficits=none`.
Its logical requirement is `scratch_bytes=68` and `scratch_file_slots=4`.
Both `declared_scratch_bytes` and `declared_scratch_slots` are `unknown`, so
neither declared scratch-capacity comparison ran. Appending `68 4` checks
an exact declared fit. Both reports keep `backing=unverified`. The Storage
owner must independently hold the required bytes and inodes for the exact
export, including metadata, retention and recovery, through the operation.

To see how much declared scratch capacity is left after the estimate, add
`--scratch-margin` after `--all-deficits` if supplied and before the
generation and budget arguments:

    mirror-intake-preflight --output structured --scratch-margin \
      sha256 80 40 2 30 200 unused 43 2

The record adds `scratch_bytes_margin=remaining:1` and
`scratch_slots_margin=remaining:0`. Here one declared byte is spare and the
file-slot declaration exactly fits. Use `short:N` to identify a shortfall of
N bytes or slots. For example, declaring zero bytes for this estimate reports
`scratch_bytes_margin=short:42`. Omitting both capacity arguments reports
`unknown` for each margin. These fields describe just the two scratch
declarations. Read `result` for the overall logical assessment and
`backing=unverified` for the backing status. The extra fields appear only
with `--scratch-margin`, and the exit status has the same meaning.

### Preview HEAD and scratch capacity together

The hosted Linux CLI exposes this preview as an explicit subcommand.
It takes arguments before any config, catalog, export, or listener setup.
Use `mrml-gitd mirror-intake-preview --help` for an offline synopsis. The
Linux Gitd image carries the [section 1 manual](../../../packages/services/gitd/man/mrml-gitd-mirror-intake-preview.1)
at `/usr/share/man/man1/mrml-gitd-mirror-intake-preview.1`.

    mrml-gitd mirror-intake-preview EXPECTED_ACTIVE PROPOSED active|candidate REFS HEAD \
      FORMAT PACK_BYTES DECODED_BYTES OBJECTS LARGEST_OBJECT \
      DECODER_WORK_UPPER STATIC_INDEX_EXPANDED_UPPER [SCRATCH_BYTES SCRATCH_FILE_SLOTS]

Pass REFS and HEAD as inline UTF-8 text arguments, including their final LF.
The preview opens no input files. For example, using Bash quoting:

    mrml-gitd mirror-intake-preview 2 5 candidate \
      $'refs/heads/main 1111111111111111111111111111111111111111111111111111111111111111\n' \
      $'refs/heads/main\n' sha256 80 40 2 30 200 unused 43 2

The standalone developer caller remains available from
`packages/services/gitd/tests/mirror_intake_preview.rs`. Compile it with the
same pinned native compiler and ordinary Git and Git Core archives. The
standalone and hosted callers use the same record format and status codes.

The single `mirror-intake-preview-v1` record labels the inventory with the
declared candidate generation 5 and prints its HEAD state and tip. It shows
42 required scratch bytes, two required slots, and margins of one byte and
zero slots. Use `active` to label an inventory with EXPECTED_ACTIVE instead.
With `EXPECTED_ACTIVE=none`, only the candidate side is valid. Pass an empty
REFS argument to supply zero rows and `none` in the HEAD position to omit
HEAD. Omitted scratch capacity yields `unknown` margins.

Every preview reports `input=declared selection=unchecked object=unchecked
backing=unverified admission=not-assessed`. Exit 0 means the declarations
produced a record. Read `capacity_result` for the logical assessment,
including `over-limit` and `indeterminate`. Invalid declarations return
exit 64.

#### Require an exact declared HEAD ref and tip

The default preview reports the full branch name and the tip from its exact
matching ref row. For a shell check that requires both values, prepend
the expectation to the usual preview operands:

    mrml-gitd mirror-intake-preview --expect-head-v1 EXPECTED_REF EXPECTED_TIP PREVIEW_OPERANDS...

Provide a full local branch and a canonical nonzero object ID in the
declared format. An exact symbolic match exits 0. A different branch or tip
exits 1, even when another row has the expected tip. A missing ref row,
detached HEAD, or omitted HEAD also exits 1 and reports an unresolved
reason. Invalid operands exit 64.

The expectation record reports the reason, logical capacity assessment, and
required scratch bytes and slots without echoing ref names or object IDs.
A HEAD match and a logical capacity shortfall can occur together. Selection
and objects stay unchecked, backing stays unverified, and admission stays
unassessed.

#### Compare two expected declarations

With `--compare-v1`, pass two sets of the same preview operands separated by
`--`. Each ref inventory and HEAD record is one argument with the same LF
requirements as the single preview. Here two synthetic SHA-256 declarations
differ only in the scratch-byte budget.

```bash
refs="refs/heads/main $(printf '1%.0s' {1..64})"$'\n'
head=$'refs/heads/main\n'
mrml-gitd mirror-intake-preview --compare-v1 \
  2 5 candidate "$refs" "$head" sha256 80 40 2 30 200 unused 43 2 -- \
  2 5 candidate "$refs" "$head" sha256 80 40 2 30 200 unused 41 2
```

The command prints one `mirror-intake-preview-compare-v1` record with
`result=different` and `changed=scratch_bytes` and exits 1.
An equal pair reports `result=equal changed=none` and exits 0. Invalid
operands exit 64. The fixed-order `changed` list names declaration fields
without printing either input. Canonical ref rows are compared in full, and
the two supported spellings of a symbolic HEAD compare equally. An omitted
scratch bound differs from a supplied bound, including zero.

Both sides are caller declarations. The record reports `selection=unchecked`,
`object=unchecked`, `backing=unverified` and `admission=not-assessed`. Use
`mrml-gitd mirror-intake-preview --compare-v1 --help` for the comparison synopsis.

#### Explain logical scratch demand

Prepend --explain-scratch-v1 to the usual preview operands to print one
mirror-intake-preview-scratch-v1 record. Its requirement_source field
describes a calculation from declarations, and limit_source describes the
caller's supplied bounds. Required scratch bytes add one type byte per
declared object to the declared decoded bytes. Each object needs one file
slot.

For example, 40 decoded bytes and two objects require 42 scratch bytes
and two slots. Caller limits of 41 bytes and one slot report
scratch_bytes_margin=short:1 and scratch_slots_margin=short:1 together.
Omitting the limits leaves both margins unknown. The scratch explanation
reports logical demand and both margins. Backing stays unverified, and
admission stays unassessed.

#### Check whether the declared plan still matches

`--check-plan-v1` compares the expected active generation with a separate
caller-reported generation and reports permission and logical capacity on
the same line. The hosted command is available on Debian. The standalone
developer preview exercises the same renderer.

```sh
mrml-gitd mirror-intake-preview --check-plan-v1 3 denied \
  2 5 candidate '' none sha256 80 40 2 30 200 unused 41 1
```

The example exits 1. It reports `permission=declared-denied`,
`generation_check=stale-plan` and `capacity_result=over-limit` together.
The byte and slot margins are each `short:1`. Use `none` for a reported
empty selection and `unknown` when a report is unavailable. Use
`unknown` for permission whenever you have no denial to report. The
command accepts no permission grant.

Exit 0 means the generation declarations agree and logical capacity fits.
Exit 1 reports a supplied denial, stale generation or known deficit.
Exit 2 means some generation or capacity checks are incomplete. Omit the
scratch limits to keep both margins unknown. Exit 64 rejects invalid
operands. Each result reports `selection=unchecked`, `object=unchecked`,
`backing=unverified` and `admission=not-assessed`.

### Keep the plan and the observation separate

Record the preview before any configured mirror check. For an independently
recorded transition from generation 2 to 5, the optional local comparison is:

    mrml-gitd mirror-check CONFIG --compare-v1 2 5 --show-expected

Keep the preview's `expected_active_generation=2` and
`proposed_generation=5` alongside the comparison's
`expected_previous_generation=2` and `expected_candidate_generation=5`.
All four values are caller expectations. Only the comparison's
`generation` with `selection=authenticated` records a locally admitted
selection. A comparison with `selection=unavailable` leaves selection
unknown and reports no `generation`.

For a preview with `expected_active_generation=none`, keep that initial
expectation with the preview. The two-generation comparison requires a
previous generation. Use `mirror-check CONFIG --metadata-v1` for a separate
authenticated observation, retaining its repository, object format,
generation and statement digest. Associate observations with a plan only
after checking the same repository and object format. Storage custody and
release decisions still require independently verified owner evidence.

Before future owner-backed staging, authenticate that the observed active
generation belongs to the same repository and export directory capability.
Require an owner-issued hold for the expected active generation, proposed
generation and exact statement digest. The hold must cover bytes and inodes,
allocation units, expiry, and capacity for retained and recovery generations.
Acquire the hold before opening or creating `publisher.lock` and recheck the
active selection and hold under that lock before creating the candidate.
A denial, stale binding or insufficient hold requires a fresh owner decision.
A consistent preview leaves every one of these conditions outstanding.

### Summarize captured reports offline

The [portable summary caller](../../../packages/services/gitd/tests/mirror_readout_summary_example.rs)
reads up to 4096 bytes of captured text from standard input. It accepts up to
one line from each of `mirror-status`, the counts-only
`mirror-ref-counts-v1`, and the preview's declaration-only `--compare-v1`
option in any order. Keep standard error and help text out of the capture.
An empty stream represents no captures. A successful capture prints one
`mirror-readout-summary-v1` line. Exit 64 rejects a capture outside the
supported formats or size, with a diagnostic on standard error and no summary.

Use the standalone build on pinned Windows or Debian. The hosted producer
commands remain Debian service entry points. To interpret one inventory
comparison, feed its saved counts-only stdout to the summary:

    ./mirror-readout-summary < counts.txt

Check `inventory_input` before interpreting the ref and HEAD fields.
Read the two dispositions together when `inventory_input=reported`.

| Fields | Interpretation |
| --- | --- |
| `inventory_refs=changed inventory_head=unchanged` | A ref was added, moved, or removed while symbolic HEAD kept the same target. |
| `inventory_refs=unchanged inventory_head=changed` | The ref rows agree and symbolic HEAD selected a different target. |
| `inventory_refs=changed inventory_head=changed` | Both the ref rows and the symbolic HEAD target changed. |
| `inventory_refs=unchanged inventory_head=unchanged` | Both declarations agree, including when a separate stock check shows a loose-to-packed conversion. |

An absent counts record is `inventory_input=missing`. A supplied failure
or usage record is `inventory_input=unavailable`. Both leave the ref and HEAD
comparison unknown. Use [the declaration comparison](#summarize-inventory-counts-alongside-declared-digests)
when you also have the previous and candidate binding records. To diagnose a
saved counts refusal on Linux, run [the HEAD inspector with `--show-ref-count`](#inspect-supplied-head-metadata)
using the original format and the saved refs and HEAD files from the side
named by the raw record or stderr. Use the previous pair for `invalid-previous`
and the candidate pair for `invalid-candidate`. If only the summary was
saved and the side is unknown, inspect each saved pair separately.

```sh
rustc --edition 2024 -D warnings packages/services/gitd/tests/mirror_readout_summary_example.rs -o mirror-readout-summary
printf '%s\n' 'repository=fixture/project object_format=sha256 generation=none' |
  ./mirror-readout-summary
```

| Field | Meaning |
| --- | --- |
| `pointer=unknown` | The capture has no usable status record. |
| `pointer=empty pointer_generation=none` | Status reported an empty selection pointer. |
| `preview=unchanged` | The preview comparison reported equal declarations. |
| `preview=unknown` | The preview comparison was missing or unavailable. |

The counts producer requires each of its inventories to contain a symbolic
HEAD branch. An empty pointer supplies no successful inventory comparison.
The summary carries inventory generations, row counts and formats as
separate fields and omits repository, ref and object names. The counts and
preview records have insufficient identity fields to associate the captures.
Treat `association=unchecked` as a separate condition and keep provenance
alongside the original records. Backing remains unverified and admission
remains unassessed. The summary reads standard input only.

### Cross-check one candidate preview with ref counts

The standalone developer caller accepts `--check-intake-pair`. Supply exactly
two captured stdout records on stdin, in order: a successful counts-only
`mirror-ref-counts-v1` record and the default `mirror-intake-preview-v1` record
for a candidate with a declared symbolic HEAD. Capture the two results
separately, confirm they came from the same local operator workflow, and
concatenate only those records. Keep the producer exit codes and original
captures. A scratch explanation is useful alongside the preview for review.
It omits generation and format, so the pair check uses the preview's own
required values, declared limits and margins.

A successful pair agrees on object format and the explicit previous and
candidate generations. Its single line shows the ref and HEAD changes,
declared capacity result and each margin. A positive margin describes the
declared limit. An omitted limit leaves its margin `unknown`. A detected
conflict, unsupported scope or invalid record exits 64 with a diagnostic on
stderr and no combined output. The default summary mode is unchanged.

These independent records lack a shared repository identifier or digest.
For example, two repositories can both report SHA-1 and generations 7
and 11. The pair check can accept those captures with
`association=unchecked`. Keep each producer's repository and export context
with its capture and confirm that context separately before using a pair.
The result keeps
`association=unchecked object=unchecked backing=unverified admission=not-assessed`.
The check opens no files or repository. This is a developer-only output
without a versioned service contract.

### Compare declared candidate bindings

The standalone developer caller accepts `--check-capture-binding`. Supply up
to two `mirror-candidate-binding-v1` declarations on stdin. Each record has
these space-separated fields in order:

```text
mirror-candidate-binding-v1 repository=OWNER/REPO object_format=FORMAT generation=N refs_sha256=DIGEST head_sha256=DIGEST
```

Use a literal repository label, `sha1` or `sha256`, a positive canonical
decimal generation, and two 64-character lowercase SHA-256 digests. The
proposed producers would hash the exact canonical sorted refs rows and
canonical symbolic branch-name line, including their final LF. This checker
takes only declared digest text. It does not read or hash refs or HEAD.
Use `unknown` for an unavailable field. An absent record leaves every
comparison missing. The input limit is 4096 bytes.

The result reports separate repository, format, generation, refs and HEAD
checks without repeating the supplied labels or digests. Exit 0 means all
five supplied declarations match. Exit 1 means at least one known field
disagrees, even if other fields are missing. Exit 2 means there is missing
evidence and no known disagreement. Invalid records or more than two records
exit 64 with a diagnostic and no result line.

A match refers only to the supplied declarations. The report retains
`association=unchecked`, `backing=unverified`,
`admission=not-assessed` and `durability=unknown`.
The versioned counts and preview records cannot be used as binding records.

#### Produce a synthetic pair from the consumed bytes

The opt-in developer fixture in
`packages/services/gitd/tests/mirror_capture_binding_fixture.rs` accepts only an
object format and one of `same`, `refs-changed`, `head-changed`,
`head-same-tip`, or `refs-and-head-changed`. It uses the shared stock-derived
ref rows and symbolic HEAD lines in memory.
SHA-256 is calculated over each exact byte slice, including its terminal
LF, using the existing Crypto Core archive. The fixture emits two
`mirror-candidate-binding-v1` records. It takes no path or supplied digest.

For example, pipe its output to the standalone checker:

    mirror-capture-binding-fixture sha1 head-changed |
      mirror-readout-summary --check-capture-binding

By default, the records share the synthetic label, object format, and
generation 7. The optional `--transition` argument labels the second record
generation 9 and leaves both digest inputs unchanged.
`same` yields a match. The checker reports the refs and HEAD digest
comparisons independently. The `refs-and-head-changed` case differs in both
digests. This demonstrates that the declarations track the fixture bytes. The
`head-same-tip` case changes HEAD from `refs/heads/main` to `refs/heads/old`
with both branches resolving to the same object in the same inventory.
The checker exits 1 with `head_check=mismatch` and the other four fields match.
The checker still leaves association unchecked, backing unverified, admission
unassessed, and durability unknown.

### Summarize inventory counts alongside declared digests

Run `mirror-readout-summary --compare-inventory` with three stdout records
on stdin in order. Supply one successful counts-only `mirror-ref-counts-v1`
record, the previous `mirror-candidate-binding-v1` declaration, and the
candidate declaration. Both declarations must have the exact object format
and respective generations from the counts record. Use captures from the
same local comparison and retain their provenance separately.

    cat counts.txt previous.binding candidate.binding | ./mirror-readout-summary --compare-inventory

Keep the three records LF-terminated and use stdout only. Omit the command's
stderr diagnostics from the transcript. A missing record or a format or
generation mismatch exits 64 with empty stdout. For a supplied binding
whose digest is unknown, use the format's `unknown` value to preserve that
distinction in the result.

The output includes added, moved, removed and unchanged counts and the two
declared digest comparisons. Different refs digests can be consistent with
a ref change. Equal digest declarations can be consistent with a no-op.
A counts/digest contradiction or conflicting repository labels yields
`result=conflict` and exit 1. Missing repository or digest values without a
known conflict yield `result=incomplete` and exit 2. A consistent report
exits 0. Unsupported counts, invalid input or a format or generation
conflict exits 64 with no summary. The same 4096-byte input limit applies.

The previous total must equal unchanged + moved + removed. The candidate
total must equal unchanged + moved + added. Totals that disagree with
these sums, including arithmetic overflow, exit 64.

For the stock-derived developer workflow, capture counts for generations
7 and 9. For the no-change control, use the full inventory and main HEAD on
both sides. For a mixed change, use the earlier inventory and the
candidate inventory with its first row for `refs/heads/early` omitted,
with main HEAD on both sides. Concatenate the corresponding counts record
with the two binding records in this order:

    { cat counts.txt; mirror-capture-binding-fixture sha1 refs-changed --transition; } |
      mirror-readout-summary --compare-inventory

Use `same --transition` for the no-change counts, and select the matching
object format for each producer. To combine mixed ref changes and a symbolic
HEAD change, keep the same earlier inventory and main HEAD. Omit
`refs/tags/new` from the full candidate inventory and set its HEAD to
`refs/heads/early`. Capture counts from that pair and use
`refs-and-head-changed --transition` for the binding records. Each side has
three refs, with one each added, moved, removed and unchanged. The consistent
report also shows `head=changed` and `head_digest=mismatch`.

The counts record carries no repository label or digest. A consistent result
leaves the relationship between counts and the declared inventories unchecked.
The report retains
`association=unchecked`, `object=unchecked`, `backing=unverified` and
`admission=not-assessed`.

### Measure an owned fixture before sizing backing

`mirror-intake-inventory-example` constructs two tiny, in-memory repository
histories, one per object format. Each history compares the supplied active
generation 2 with candidate generation 5 and advances one branch. The default
run takes no arguments. The example opens no repository, network connection, or export.

The example uses the ordinary pack decoder to measure exact compressed
and decoded bytes, object count and largest decoded object. It builds one
canonical v2 index in memory, counts its bytes, and measures the literal
ref and HEAD rows. Each candidate ref must resolve to a commit in that pack.
It uses the existing inventory comparator to pin the repository label, object
format and both generations, then forms the unsigned candidate statement
digest used by the separate owner request model. The expected active
generation stays a separate field for that request.

Build `packages/services/gitd/tests/mirror_intake_inventory_example.rs` with
the pinned native Git and Gitd providers and the development preflight model.
Use the ordinary `mrml_git_core`, `mrml_crypto` (core),
`mrml_gitd_edge`, `mrml_gitd`, and `mrml_gitd_offline_preflight` externs
with the same dependency search paths as those builds. Run the developer
executable without arguments. It prints a logical inventory for SHA-1 and for
SHA-256. Keep it outside the installed package.

The demonstration caps the compressed pack at 64 KiB, the expansion
budget at 128 KiB, object count at 32, and each ref inventory at 4 KiB.
The canonical index size is a measured artifact in either format. It
does not predict publisher index construction work, which stays unknown for
SHA-1 and unused for SHA-256. Decoder work remains unknown. The existing
logical calculator therefore reports indeterminate capacity for these fixtures.
Ref-tip membership and the unsigned digest do not verify reachability,
publisher identity, active selection or backing. The next live dependency is
the authenticated storage owner described below.

On a successful pass the decoder reports the actual decrease in its
in-memory expansion budget. `fixture_expansion_charged_bytes` equals
`fixture_expansion_limit_bytes` minus `fixture_expansion_remaining_bytes`.
The byte allowance counts inflated payloads, including delta programs, and
reconstructed delta results. It can exceed the decoded object bytes. The
example reads the existing counter after one parse, without visiting or
expanding the pack again. These counters have fixture-local byte units.
The publisher's separate file-decoder work units and storage backing are
still unverified.

The standalone example also accepts
`--expansion-limit sha1|sha256 BYTES` to run just one fixed fixture with a
canonical decimal ceiling from 0 through 131072 bytes. For these fixed packs,
ceilings of 431 (SHA-1) and 527 (SHA-256) give exact fits with zero expansion
bytes remaining. A ceiling of 430 or 526 respectively exits 2 and prints one
`mirror-intake-inventory-refusal-v1` record with `reason=pack-too-large`.
No complete charge, index, or capacity result is reported for a refused pack.
Invalid command arguments exit 64. The no-argument run preserves its two
`mirror-intake-inventory-example-v1` records and default ceiling.

The fixture records are whitespace-separated key-value fields with explicit
version tokens. They are separate from the hosted preview JSON schemas.
A successful record still reports `decoder_work=unknown`,
`backing=unverified`, and `admission=not-assessed`.

#### Verify a saved fixture receipt

Each signed snapshot statement binds exactly one pack digest. An inventory
receipt describes that pack at one expected generation transition and one
fixture ceiling. Summing receipts from separate packs would describe a
local workload, and supplies no compatibility or authority for publication.

Save one versioned success or refusal record, including its terminating LF.
Run the same developer binary with `--verify-receipt FORMAT BYTES` and send
the saved record on standard input. For example:

```sh
mirror-intake-inventory-example --expansion-limit sha1 431 |
  mirror-intake-inventory-example --verify-receipt sha1 431
```

The verifier reads at most 1025 bytes to enforce its 1024-byte receipt
ceiling. It regenerates the selected fixed fixture once and checks the
entire record byte for byte. A match exits 0 and reports the fixture's
original exit code (0 for a measured inventory or 2 for expansion refusal).
A mismatch exits 1, and an oversized receipt or invalid arguments exit 64.
A combined two-line default report, changed digest, different ceiling or
different format cannot match a single selected receipt. There is no file
or pack argument. The verification record leaves decoder work unknown,
backing unverified, and admission unassessed.

### Check a private multi-pack declaration offline

`mirror_intake_multipack_example.rs` runs one fixed SHA-1 example in memory.
Build it with the pinned native compiler, ordinary Git Core and Crypto
archives, and their matching dependency search path. Link the Git provider
with the explicit `gitd_offline_graph_fixture` feature for the strict
graph walker. Run the example without arguments. It has no installed Gitd
command or repository operand.

The example checks the declared order and verifies both pack/index pairs
before generating a candidate statement digest. Each pair binds its pack
and index SHA-256 digests, exact byte lengths, and object count. The same
statement binds the repository label, generation, and exact supplied refs
and HEAD bytes by digest. The validator checks Git pack data with a shared
expansion budget, rebuilds each canonical v2 index, and requires exact
index bytes. The private fixture limits each file to 16 MiB, the combined
encoded bytes to 64 MiB, the expansion charge to 16 MiB, and the list to
32 pairs and 65,536 physical pack entries across the whole generation.
Missing, extra, duplicate, and over-budget
pairs produce no statement.

For a declaration-only comparison, use the private example's bounds mode
with the largest declared pack size and the sum of all declared pack entries:

    mirror-intake-multipack-example --preflight-bounds 16777216 65537

Here `pack_result=within-limit` and `generation_result=over-limit`. Each
physical pack entry counts toward the generation limit, including copies of
the same object in different packs. Splitting a pack can change the largest
member size. All entries still count toward the same generation.

The retained rustc-cet main-only receipt counted 450,763 entries and stopped
after reading 16,777,217 bytes from one pack stream. Those declarations
exceed both limits. The byte count is a lower bound for that stream.
The mode does not read any pack or check index size, combined encoded bytes,
expansion, or closure. Exit 0 reports that both declared bounds fit, exit 2
reports that either is exceeded, and exit 64 reports invalid operands.
Every result retains `backing=unverified` and `admission=not-assessed`.

The same canonical ref and HEAD parser used by the single-pack reader
supplies every declared ref root to Git's strict typed graph walker.
Its loader uses only the objects decoded from the verified candidate
pairs. It bounds lookup count and payload bytes and refuses missing links
or conflicting duplicate objects. The example checks a commit, tree and
blob across the two packs. It emits `closure=complete` only after every
reachable object resolves. The record retains `input=unverified`,
`backing=unverified`, and `admission=not-assessed`. The shipped single-pack
export and the publisher and reader entry points remain in force.

The private example signs its fixed synthetic selection with the existing
recovery fixture publisher. The read-only admission check uses the same
Gitd detached v6 signature verifier and compares the submitted public key
with the independently configured fixture pin. It also compares the
repository, SHA-1 format, generation, refs and HEAD with the approved
selection. A signature covers the byte-exact multi-pack statement and
its ordered pair records. The legacy single-pack statement has another
domain and cannot authorize this view. Only a signature check followed
by the pair and reachable-object checks yields the view. The example
reports fixture signature verification while leaving backing unverified
and production admission unassessed.

For a file-backed stock Git check, pass `--write-stock-fixture NEW_DIRECTORY`
to the same developer example. It writes two new disposable bare repositories.
The export view is built after closure validation and maps exact request
names to the verified pack/index bytes and derived HEAD, ref advertisement,
and pack listing. It opens no source paths. Every response is at most
16 MiB. Bare-repository config and packed refs are fixture framing and
cannot be requested through the view.

Use a fresh scratch client and restrict Git transport to `file`. Replace
PREVIOUS_URI and CANDIDATE_URI with `file://` URLs for `previous.git` and
`candidate.git` in the output directory.

    git clone --no-local --no-hardlinks --no-checkout --template= PREVIOUS_URI CLIENT
    git -C CLIENT fetch --no-tags CANDIDATE_URI refs/heads/main:refs/remotes/origin/main refs/heads/topic:refs/remotes/origin/topic
    git -C CLIENT fsck --strict --no-reflogs --no-dangling

The candidate advances `main` by one commit and retains `topic`. Compare the
full ref IDs with the `info/refs` files, check the fetched parent and blob,
and require that the client has no `objects/info/alternates` file.
For a separate literal pack-list check, initialize a fresh bare SHA-1
client and run stock `git http-fetch -a -w refs/heads/main TIP URI` first
with the previous tip and file URL, then with the candidate tip and file
URL. This exercises stock static pack discovery without a listener.
Compare the client's pack/index bytes with the admitted source pairs.

#### Bind the bounds check to the saved source selection

Use a frozen receipt for the repository, storage object format, full ref
and commit ID. Compare the symbolic HEAD and every ref row required by
the approved selection. A resolved HEAD ID does not identify the branch
it names. The repository's project identity comes from the approved
source record.

Use the saved readouts when they describe that exact scope. If a fresh
local identity reading is needed, use the approved checkout or bare
repository. Set `STOCK_GIT` to an absolute path to the approved stock
Git executable with `--no-lazy-fetch` support, `REPOSITORY` to the
absolute repository directory, and `EXPECTED_GIT_DIR` to the Git
directory recorded for that repository. Run as the non-root user
already allowed to read it:

    (
        set -eu
        read_local_git() {
            env -i PATH=/usr/bin:/bin LC_ALL=C \
                GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
                GIT_ALLOW_PROTOCOL= GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 \
                "$STOCK_GIT" --no-replace-objects --no-lazy-fetch -C "$REPOSITORY" "$@"
        }
        test "$(read_local_git rev-parse --absolute-git-dir)" = "$EXPECTED_GIT_DIR"
        read_local_git rev-parse --show-object-format=storage
        read_local_git symbolic-ref --quiet HEAD
        read_local_git rev-parse --verify --end-of-options 'refs/heads/main^{commit}'
        read_local_git for-each-ref --sort=refname --format='%(refname) %(objectname)'
    )

Compare these readouts with the receipt and stop if a command fails or
a required value is missing or differs. An unavailable symbolic HEAD
blocks a HEAD-bound match. It does not erase cap refusal evidence for a
separately pinned main-only measurement. These queries do not fetch,
stage, publish, open a listener or create a journal.

| Saved scope | Exact full pack length | Capped byte lower bound | Physical entries | Expected bounds result |
| --- | ---: | ---: | ---: | --- |
| mrml.ca SHA-1 generation-1 rehearsal, symbolic HEAD at `refs/heads/main`, tip `5ddbb913602f48c1d64bbc48316e1647b287f03f`, main only | 1,900,291 | — | 492 | Exit 0, both reported limits fit. |
| rustc-cet SHA-1 `refs/heads/main` at `3dff72113a18132b9b38267c77cea4ea04893675`, main only | Unknown | 16,777,217 | 450,763 from the pack header | Exit 2, both limits exceeded for the measured stream and selection. |

Use an exact byte count only for a complete pack. The rustc-cet stream
stopped at the lower bound. That observation can establish a byte-limit
refusal, and it supplies no full length or fit result for another
encoding. The official tags and `refs/heads/upstream-vendored` were
outside that measurement. Use no pack data for this receipt comparison.

After matching the selection, pass the saved byte and entry values to the
existing developer bounds mode, with `BOUNDS_EXAMPLE` set to the absolute
path to the approved private example binary:

    "$BOUNDS_EXAMPLE" --preflight-bounds 1900291 492
    "$BOUNDS_EXAMPLE" --preflight-bounds 16777217 450763

The second exit is expected to be 2. Keep the lower-bound label from the
receipt beside its output. The command treats the values as declared and
reports `backing=unverified` and `admission=not-assessed`.

The archived mrml.ca rehearsal verified the exact generation-1 selection
with the released loose-object path and a development snapshot signer.
That export retained 492 loose objects and no pack. The private
multi-pack path still refused those inputs at its 16 MiB shared
expansion ceiling. The measured decoded object bodies alone total
17,718,197 bytes before delta instruction work. A fit on the two
reported limits supplies no new closure verification, immutable Storage
custody, production signer approval, or deployed TLS evidence.

#### Check a decoded-body lower bound

After matching the saved selection, the private example can compare a
caller-supplied decoded-body lower bound with the shared expansion ceiling:

    "$BOUNDS_EXAMPLE" --preflight-expansion 17718197

For the retained mrml.ca generation-1 receipt, this reports
`result=over-limit` and exits 2, even though the encoded pack bytes and
entry count fit. Every final body is charged, and delta instructions can
add to that charge. At or below the ceiling, it reports
`result=indeterminate` and exits 1. Invalid operands exit 64. The
report opens no files and leaves decoder work unknown, backing
unverified, and admission unassessed. A decoder's generic `TooLarge`
error alone does not establish which limit was exceeded.

For the fixed synthetic two-pack fixture, ask the same example for the
exact successful expansion charge:

    "$BOUNDS_EXAMPLE" --report-checked-expansion

This report appears only after every declared pair and the complete
selected closure pass. The charge is the shared expansion limit minus
the final remainder. It includes the bytes charged for reconstructed
bodies and delta instructions. An omitted pair or a failed decode
returns the existing refusal without an exact charge. A partial read
supplies no complete measurement. If a separate receipt provides a
body-byte lower bound, use the declared mode above. The exact charge
covers the checked fixture, leaves decoder work unknown, and carries
no backing or admission claim.

#### Reopen a saved pending fixture

Build `packages/services/gitd/tests/mirror_intake_multipack_example.rs` as a
test harness with the pinned compiler, `--edition 2024 --test -D warnings`,
and matching dependency paths and archives for `mrml_git`,
`mrml_git_core`, `mrml_crypto`, `mrml_openpgp`, and `mrml_runtime`.
Enable `gitd_offline_graph_fixture` when building the Git provider. With
panic-abort archives, also pass `-C panic=abort -Zpanic-abort-tests` to the
harness build. The commands below use `HARNESS` for the resulting test executable.

Choose an absolute, nonexistent disposable directory with an existing parent.
Keep the same `MRML_GITD_REOPEN_ROOT` for the writer and both fresh reader
processes. This example uses a POSIX shell.

```sh
export MRML_GITD_REOPEN_ROOT=/absolute/scratch/new-pending-fixture
HARNESS --ignored --exact mirror_pending_reopen_fixture::save_pending_reopen_fixture --nocapture
MRML_GITD_REOPEN_CASE=complete HARNESS --ignored --exact mirror_pending_reopen_fixture::reopen_pending_fixture --nocapture
MRML_GITD_REOPEN_CASE=incomplete HARNESS --ignored --exact mirror_pending_reopen_fixture::reopen_pending_fixture --nocapture
```

The complete reader reports `closure=complete reachable=4 selected_generation=2`.
Pending generation 3 has symbolic HEAD at `refs/heads/main`, which advances
to `d99283fdce66df32cfa0353eaac0017bfdf10c2e`. The
`refs/heads/topic` tip stays at `c070aec8734e89201c6fdf394aed4f2c4b3778ee`.
The incomplete reader reports
`closure=refused reason=MissingPair selected_generation=2 selected_reachable=3`.
After refusing generation 3, it reopens generation 2's saved refs, HEAD, and
both pack/index pairs from the selected fixture. It checks the full retained
closure and requires its statement to match `selected.statement`.
Verify that the statement and fixture bytes remain unchanged after both reads.
The reader checks local synthetic inputs, with no source repository access
or Storage grant. Storage reservation, immutable owner handles, and durable
settlement remain separate prerequisites.

### Storage-owner handoff

The [hosted Storage owner pilot proposal](../operations/STORAGE_OWNER_PILOT.md)
defines the reservation and durable settlement needed by the Gitd consumer.

The model's `assess` produces a `LogicalFit` only when all applicable bounds
are known and within logical limits. The administrative caller can turn that
value into an `owner::OwnerRequest` for the exact export directory device,
inode and UID, expected active generation, proposed generation, storage-owner
UID, and SHA-256 of the exact Gitd snapshot statement. The statement already
binds the repository, format, candidate generation, original pack, refs, and
symbolic HEAD. Use Git Client's separately supplied ref inventory with the
existing canonical Gitd refs and HEAD validation when that client handoff is
available. The resource request consumes the statement digest and does not
parse `refs.txt`, verify a signature, or assign storage authority.

Logical scratch covers one kind byte per object plus its decoded payload.
The request adds the staged pack and explicitly declared additional
candidate-file payloads and slots, including installed objects, an applicable
pack index, refs, proof files, and publisher bookkeeping. File payloads receive
an allocation-unit allowance per file. Directory and filesystem metadata,
retained generations and prior candidates, and rollback and recovery headroom
are separate already-accounted bytes and inode allowances. Include files
that coexist through staging, pointer replacement and recovery. The owner
must verify those allowances against the actual backing and retention state.

For a component view, call `OwnerRequest::required_breakdown(allocation_unit)`
in the development model. It returns named `Space` values for staged pack,
scratch, candidate files, alignment headroom, metadata, retained generations,
and recovery, plus the same total as `required`. The alignment headroom is
one allocation unit minus one byte for each staged, scratch, or candidate
file slot, with no extra inodes. The already-accounted metadata, retained,
and recovery allowances add directly to the total.

To see a logical shortfall with small declared values, run:

    mirror-intake-preflight sha256 80 40 2 30 200 unused 41 1

Exit 2 reports `exceeded=scratch-bytes`, `required=42` and `limit=41`.
The same record reports two required scratch file slots and one declared slot.
An estimate with both scratch declarations set to the required values (42 and
2) is within the logical limits.

Build `mirror_intake_reservation_example.rs` from the same development test
directory using the pinned compiler, native flags and two `--extern` libraries
used for the preflight CLI. Run the resulting command without arguments:

    mirror-intake-reservation-example

It uses the same 80-byte staged pack and 42-byte scratch declarations, with
fixed synthetic publication identifiers and added allowances. The output starts
with `input=synthetic` and `backing=unverified` on the versioned header and
prints the component rows below. An eight-byte allocation unit and six
eligible file slots contribute 42 bytes of alignment headroom.

| Component | Bytes | Inodes |
| --- | ---: | ---: |
| Staged pack | 80 | 1 |
| Scratch | 42 | 2 |
| Candidate files | 13 | 3 |
| Alignment headroom | 42 | 0 |
| Metadata | 8 | 1 |
| Retained | 64 | 2 |
| Recovery | 9 | 1 |
| Total | 258 | 10 |

The component totals explain the declared estimate. The storage owner must
supply evidence for the actual export, capacity in both units, retention and
recovery scope, and reservation window. The example opens no export and makes
no reservation.

An abandoned candidate's hold stays in the declared recovery allowance while
it remains outstanding. When the declaration removes that hold, the next
estimate still counts retained generations and other recovery allowances.
A new comparison reflects the changed declaration and provides no evidence
about actual backing or whether capacity can be released.

An `owner::ResourceRecord` is plain comparison input. `compare_record` checks
the exact request, claimed owner, validity window, allocation unit, and both
capacities. It returns the computed requirement. A match proves consistency
of the supplied fields only. An enforceable lease still needs an authenticated
storage-owner implementation of the held prototype's `ReservationOwner` and
`HeldReservation` contract. Its receipt must bind the same request and observed
export directory capability, reserve both bytes and inodes through an expiry
in the owner's clock domain, and hold that capacity through promotion or
cleanup. In a future integration, acquire the lease before the first write in
`mirror_ingest::publish` and recheck the authenticated active selection and
lease under the publisher lock before creating the candidate. Stop writes
before expiry. Neither the comparison nor the CLI acquires or consumes a lease.

For a dry-run handoff, the development model exposes
`owner::plan_handoff` over the declarations and a separate observation.
An unavailable observation differs from a declaration that the same export
has no active snapshot. Obtain the observation independently. The model
cannot verify it. The request's expected active generation must match the
observation, including an explicit empty selection.

- **Prepared** yields the existing owner request and its checked byte and
  inode demand for the declared allocation unit. The storage owner still
  has to verify and reserve backing.
- **Unchanged** means the supplied selection matches the proposed
  generation and exact statement digest. It prepares no new request and
  computes no new demand.
- **Denied** means the declarations could not be reconciled or costed.
  Unavailable or changed selection, an export mismatch, a conflicting
  statement, a known shortfall and an unknown bound stay distinct.

The ordinary preflight CLI retains its current output and exit codes.
This handoff compares values without opening a directory, verifying a
signature, reserving capacity, changing the active selection, or issuing
recovery or release instructions.

The reservation example has a separate synthetic handoff display:

    mirror-intake-reservation-example --handoff-v1

It runs the developer model against three fixed cases. A declared empty
export prepares a logical request for 258 bytes and 10 inodes. An
unavailable observation is denied without a request. A selection matching
the expected generation and the proposed statement is unchanged and
prepares no request. Every line includes `input=synthetic` and
`backing=unverified`. Exit 0 means the example produced its expected
outcomes, including the expected denial. It does not confer authority.
Exit 1 means the synthetic outcomes diverged, and exit 64 rejects
unsupported arguments. The no-argument component display is unchanged.

### Mirror lifecycle evidence

The hosted comparison authenticates the selected snapshot at the time of
the read. `check_active_snapshot` checks the signed statement, configured
key pin, canonical refs and HEAD, object graph, and optional P-521 frontier
receipt. It rechecks the active generation and snapshot directory identity
before returning. The signed pack digest describes the input to publication.
The read verifies the installed ref graph. `check_configured_mirror` returns the
generation, HEAD and tip. The frontier receipt records commit admission
under the configured policy. [Snapshot reader](../../../packages/services/gitd/src/mirror_read.rs)
and [commit policy](../../../packages/services/gitd/src/mirror_commit_policy.rs).

Keep the existing CLI outcomes distinct. `mirror-status` reads the pointer
and checks structural provenance. `--probe-v1` exit 0 reports a verified
selection, and exit 2 reports a verified selection that failed an exact
tuple expectation. `--compare-v1` exit 0 means the previous or candidate
generation matched, and exit 2 means another authenticated generation was
observed. Exit 1 from either option means the check obtained no authenticated
observation. It supplies no evidence of absence, prior selection, rollback
or cleanup. Exit 64 rejects the arguments before the read. The comparison
reports unknown durability for each observation outcome. The separate
`recovery-status` command checks mirror configuration separately and excludes
the mirror from its writable repository receive-transaction journal counts.
[Hosted entry point](../../../packages/services/gitd/src/main.rs)
and [repository recovery inspection](../../../packages/services/gitd/src/startup.rs).

The demand model is `OwnerRequest`, `PublicationBinding` and
`ResourceRecord`. `compare_record` evaluates request equality, a claimed
issuer, a time window, allocation rounding and independent byte and inode
limits. It provides consistency arithmetic. The held development prototype
at `850e3eeae6ad730c6454c1d0fd31bccba767ccb9` uses
`packages/tests/gitd-offline-intake/src/reservation.rs`.
`ReservationOwner::authenticated_uid` reports the owner UID and
`ReservationOwner::observe(DirectoryIdentity)` returns
`Observation::Advisory` or `Observation::Held(HeldReservation)`.
`HeldReservation` carries the export scope, byte and inode capacity,
allocation unit, and start and expiry instants. The prototype checks a
claim within a live window. It has no persisted publication ID, authenticated
reconciliation receipt or reader for owner history. The released mirror
publisher has no deployed owner provider. The storage service's
`StorageAuthorityReservation` reserves a handle table entry and its
`FilesystemOpenReservation` prepares an open. Those interfaces supply no
capacity or recovery record for a hosted mirror export.
[Resource comparison](../../../packages/services/gitd/tests/mirror_intake_resources.rs),
[storage authority](../../../packages/services/storage/src/authority.rs),
and [filesystem open](../../../packages/services/storage/src/filesystem_open.rs).

In `mirror_ingest::publish`, opening or creating `publisher.lock` is
already a write. The publisher syncs the prepared snapshot and its published
directory entry, then syncs the pending pointer before replacing `active`.
Failure of the final directory sync can leave the candidate visible with
durability unresolved. The publisher returns an error annotated with this
boundary. Its return and the optional admission receipt leave no durable
record of the storage owner's reconciliation. A later authenticated read
can observe either expected generation, or a later generation. The read
does not establish where the previous operation stopped.
[Publication sequence](../../../packages/services/gitd/src/mirror_ingest.rs).

#### Readouts after an uncertain publication

If publication reports that the active pointer was replaced but the
final directory sync failed, retain that diagnostic with the comparison
result. The comparison can identify the authenticated selection visible
at the time of the read. It still reports `durability=unknown` and
`capacity-release=not-authorized`.

| Comparison result | What the operator observed |
| --- | --- |
| `candidate` | The proposed generation is visible and authenticated. The final directory sync and reconciliation remain unverified. |
| `previous` | The prior generation is visible and authenticated. The candidate may still have retained data or recovery obligations. |
| `other` | A different authenticated generation is visible. The read cannot identify the outcome of the earlier attempt. |
| `unavailable` | The check obtained no authenticated selection. It supplies no evidence that the export is empty or that either generation was removed. |

The developer example's `unchanged` compares supplied declarations. It
supplies no observation for this table. Without current authenticated
owner history, record reconciliation as **history unavailable**. Reserve
**pending** for an owner-authenticated unresolved attempt. Leave capacity
release to the storage owner in every case.

The synthetic example's `prepared` result is a logical request.
It leaves `backing=unverified` and supplies no reservation or durability
evidence. An authenticated selection after a final-sync error is a
separate observation. Preserve the attempt diagnostic and its owner
record. Before considering another write, the owner must reconcile
the prior attempt, confirm the durability boundary, and determine
which retention and recovery obligations still apply. A visible
previous generation or an unavailable observation does not establish
that the attempted write had no effect.

#### Smallest read-only consumer

Add this view only when a storage owner supplies authenticated publication
history. Reuse one result from the existing authenticated selection check.
Bind the result to the repository, object format, held export identity,
selected generation and exact verified statement digest. Take the identity
from the same retained export directory capability used for the check.
HEAD and tip can remain diagnostic fields. Present the observation as an
authenticated selection or unavailable. Present owner reconciliation
separately as **settled for that selection**, **pending** when the owner
authenticates an unresolved publication, or **history unavailable**. The
last state includes a missing, stale, mismatched, or unverifiable owner
record.

The view reports **settled for that selection** only when fresh authenticated
history binds the same export, publication attempt, reservation, selected
generation and statement, and names a completed durability boundary on the
owner's backing filesystem. A verified observation is required for that
label. If the owner revision or selected generation changes during
correlation, the read supplies no settled result. Use the owner's
publication sequence or an equivalent freshness boundary to avoid joining
an older completion to a newer observation. Report the state as of the
successful check. The view carries no lease handle, storage capability,
recovery action, or capacity-release authorization. Keep both existing
probe formats unchanged.

#### Migration gates

1. **Establish the backing and the owner record.** The actual owner must
   authenticate its principal and the exact export capability, identify
   the backing filesystem and its supported synchronization guarantees,
   and provide enforceable, independently accounted bytes and inodes.
   Bind the request to the prior selection (including explicit genesis),
   candidate generation, and exact snapshot statement digest. Record a
   distinct reservation/publication identity and freshness boundary.
   Account for staged input, decoded work files, published objects and
   metadata, and the simultaneous retention and recovery obligations.
   Plain caller fields, free-space observations and advisory quotas fail
   this gate. The owner must specify how a recovery hold survives the
   write lease deadline and restart.
2. **Persist the uncertain boundary under owner control.** Before the
   first publisher write, bind the lease to the export capability. Under
   the publisher lock, recheck the authenticated previous selection,
   statement binding, capacity and window. Before pointer replacement,
   the owner must be able to recover the attempt and both retention
   obligations even if a terminal update is lost. After ambiguity the
   owner supplies an authenticated record of the observed selection,
   the completed durability boundary, and the retained obligations
   still covered. Keep pending and unavailable outcomes distinct.
   An observed rename, a completed admission receipt, an expired write
   window or absence of a publisher process is insufficient.
3. **Connect a read-only consumer after those gates.** Qualify bounded
   synthetic records on pinned Windows and non-root Debian. A matched
   authenticated observation and fresh settled record can describe
   settled durability. Check previous and candidate selections, explicit
   pending, unknown selection, missing history, stale or replayed
   history, a different export or backing epoch, and a wrong generation,
   statement or reservation. Verify that an observation/owner sequence
   change prevents correlation, and that no record grants a write or
   release. Verify existing probe compatibility with the same inputs.
   Owner storage qualification and any actual release procedure require
   separate authorization and evidence. The reporting view cannot make
   that decision.

## Optional SHA-256 commit-signature policy

### Staged onboarding

Record the owner-approved repository identity, SHA-256 object format,
canonical export path, and public signer pin independently of the
pack and signature submitted to the publisher. Verify the repository
identity against the authenticated catalog. Record the expected initial
symbolic HEAD and signed ref inventory from the reviewed source. Compare
the intake refs and HEAD with that inventory before ingest.
Configure the snapshot publisher pin and the separate commit signer pin
from their respective trusted public keys.

```text
sha256_mirror=OWNER/REPOSITORY|ABSOLUTE_EXPORT_ROOT
mirror_key_sha256=OPENPGP_PUBLISHER_KEY_DIGEST
mirror_p521_key=/etc/gitd/mirror-commit.pub
mirror_p521_key_sha256=HEX
mirror_frontier_key=/run/secrets/gitd-mirror-frontier
mirror_p521_genesis_tip=REVIEWED_SHA256_HEAD_TIP
```

Pin the SHA-256 of the exact canonical two-field OpenSSH P-521 public key
file. Install it as a single-link regular file owned by the Gitd UID with
mode 0444. Provision an independent random 32-byte frontier key outside the
export. Use a single-link regular file owned by the Gitd UID with mode 0400
or 0600. The publisher and configured hosted reader need the frontier key
on a protected mount. Only the publisher needs write access to the export.
The OpenPGP publisher pin still authenticates the submitted snapshot.
The commit pin requires exact Git commit payloads signed with OpenSSH P-521
in the `git` namespace using SHA-512. OpenPGP and ML-DSA commit policies
for other Gitd operations remain independent.

The optional `mirror_p521_genesis_tip` binds first admission to the
independently reviewed HEAD tip. Supply the exact nonzero SHA-256 Git
object ID in 64 lowercase hexadecimal digits. Gitd compares the tip
of the branch named by the authenticated snapshot HEAD before writing
the first receipt. A different correctly signed tip is refused. Later
generations may advance to new signed tips. Their receipts continue to
authenticate the original genesis pin. Existing unpinned receipts keep
their original format and remain usable with the existing configuration.
Enable or change the genesis pin only on a new empty export.

Start with an empty dedicated export. Use `mirror-status` to confirm the
absence of a selection. Run `mirror-ingest` offline against the reviewed
generation. The first generation must verify every reachable commit;
the publisher creates the initial receipt only after all checks pass.
There is no initial receipt to import, and a caller-supplied tip cannot
establish the frontier. Run `mirror-check` in a fresh process before
opening discovery and compare its generation, symbolic HEAD, and full
tip against the reviewed values. Each later ingest authenticates and checks the selected
generation before accepting its reachable commits as already admitted. The
walk starts at every ref, follows annotated tags and follows every parent
of each newly reached commit. Each walk is bounded to 16,384 distinct
visited objects and 64 MiB of visited object contents. Failed checks keep
the previous pointer and receipt intact.

The publisher persists the HMAC-SHA-256 receipt with the snapshot before
switching `active`. The receipt binds the commit pin and canonical export
path to the signed statement, which binds the mirror identity, format,
generation, pack, refs and HEAD. `mirror-check` and a configured reader
require a valid receipt. An existing export without a matching receipt
fails closed on opt-in. Resolve a missing or mismatched pin, frontier key,
or receipt against the independently recorded setup. Preserve an existing
selection and its data for review. A legacy selection cannot establish the
P-521 frontier.

The three P-521 fields are an all-or-none opt-in on SHA-256. With all
three absent, SHA-256 remains on the snapshot-signature policy and legacy
SHA-1 uses its static profile and existing OpenPGP snapshot key pin.
The older `sha1_mirror_key_sha256` field remains a valid spelling for
SHA-1. A configured mirror always requires its snapshot key pin. Keep the export
and selection under publisher control. The receipt authenticates admission
of a generation and does not provide protection against an administrator
rolling back the entire store. [HMAC](https://www.rfc-editor.org/rfc/rfc2104)
and [OpenSSH SSHSIG](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig).

Publication synchronizes the receipt and staged repository, renames the
generation into the export, and synchronizes the export directory. Then
it synchronizes the pending pointer, atomically replaces `active`, and
synchronizes the export directory again. A process exit before replacing
`active` leaves the prior generation selected. A fresh reader can see the
admitted new generation after that rename, before the final directory
sync returns. If the final sync fails, keep both generations and their
reservations. Follow [the uncertain-publication readout](#readouts-after-an-uncertain-publication)
after restart as well. The storage owner must reconcile the exact attempt
and its durability boundary before a retry or release. Interrupted
publishers can leave an already-published orphan and a pending pointer.
A later authorized ingest uses a fresh generation number and keeps those
files out of discovery.

The host recovery test terminates the publisher at six boundaries and
checks the selected generation in fresh offline and hosted-reader
validation processes. This exercises process exit and restart. Physical
power-loss behavior requires a separate storage test.

A reader process retains up to eight distinct advertised generations. At
capacity, new-generation discovery fails closed until a controlled reader
restart. Use the stable repository URL for new Git operations after restart.
Previously issued URLs depend on that reader's generation registry. The
publisher keeps older snapshots for active readers.

### Release and runtime boundaries

Build the regular Gitd release target. The signed stock-Git fixture and
process-exit hooks are compiled through `cfg(test)`. The separate RSA
hosted integration is a local test checkpoint. Keep its provider, authority
and transport fixture binaries and data outside the release artifact.
Provisioning the production pins and qualifying the matching P-384
Certd handshake remain separate tasks.

A runtime qualification may reuse an already approved isolated gVisor
profile with a read-only reader export and a separate writable publisher.
Check hostname and certificate authentication, clone and fetch, and a
reader restart with the exact admitted receipt. Treat host-only results
and the disposable RSA HTTPS proof as separate from that runtime gate.
