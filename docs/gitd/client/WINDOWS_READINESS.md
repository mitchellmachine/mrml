# Windows Git replacement readiness

Use a fresh native Windows checkout and the installed Rust GNU/LLVM-MinGW toolchain.
Record the source commit, client binary digest, commands, exit status, and oracle
version for each run. Keep fixture secrets out of command lines and logs.

- Bootstrap with `cargo build --locked --offline`. Run
  `mrml.exe build org.mrml.tool.git --target windows --release`,
  `mrml.exe test org.mrml.tool.git --target windows --release` and
  `mrml.exe assurance check`. Repeat the package checks on Linux.
- Invoke `target/mrml-native/windows/release/mrml-git.exe` by absolute path.
  Use a fresh process with an isolated profile, no production credentials, and
  only Windows system directories on PATH. Check that git.exe cannot resolve.
  Invoke stock Git separately by absolute path for independent checks.
- In directories with spaces, initialize SHA-1 and SHA-256 fixtures. Stage,
  commit, inspect, branch, switch, rename, merge and restore. Compare trees,
  parent IDs, staged bytes and clean/dirty status with stock Git. Test rejected
  options, locked files, interrupted index and ref writes, concurrent writers,
  non-ASCII names, case-only renames, reserved names and reparse points.
- In a disposable linked worktree with pending edits, stage and commit while
  snapshotting both HEADs, indexes and working files. Check shared refs and
  objects and prove that the other checkout keeps its HEAD, index and contents.
- For current published MRML history, follow the
  [stock Git and OpenSSH audit](../../human/VERIFY_COMMITS.md#audit-github-main)
  and confirm the signing identity independently. The in-tree
  `verify-commit --mrml-guide-p521 FULL_COMMIT_ID` flag is for historical
  commits signed with the previous P-521 key compiled into the verifier.
- Retain the historical Ed25519 and other signed fixture checks within their
  verified scope. Use disposable signed fixtures to check that a changed
  payload and an unauthorized signer are rejected.
- Ordinary read-only `verify-commit` with experimental SSH enabled and
  `gpg.format=ssh` supports one unconditional P-521 entry in the owner-trusted
  repository-configured `gpg.ssh.allowedSignersFile`. Use one literal
  principal, the `ecdsa-sha2-nistp521` key type, and the public key blob.
  This profile does not admit signer options or multiple principals. The
  existing RSA and Ed25519 profiles and the separate guide pin are unchanged.
- Qualify the intended Windows signer and publication flow, and a reversible
  desktop trial separately.
- Against an isolated authenticated endpoint, clone, fetch and fast-forward
  push, then reject bad credentials and a stale push. Check both peers' refs
  and object integrity after disconnecting during transfer.
- From the repository root, Windows CI uses `ls-files --eol -- '*.sh'` and
  Linux CI uses `ls-files -z -- '*.sh'`. Run the Windows release and
  `node packages/tools/git/tests/windows/ls-files-eol.cjs` to compare both
  outputs with stock Git, including opposite index/worktree line endings.
  The EOL profile covers regular stage-zero files, simple repository text/EOL
  rules and basename suffix selection. External attribute files and arbitrary
  Git pathspecs are outside this profile. Windows path reads use the existing
  conservative ASCII component checks.
- Host checkpoint and rollback
  use stash create/store, rev-parse HEAD, and checkout with a pathspec.
  Inspect attributes and filter configuration for each candidate repository
  before including LFS in that repository's acceptance run. Observe executable
  selection in an actual disposable desktop worktree and Handoff.

## Planned network default: Tor

The planned native MRML Git default is Tor for clone, fetch, push, remote discovery, and mirror checks. Under that design, every new connection or retry opens a fresh Tor stream on a separate circuit. Circuits and pooled connections stay separate from other operations, identities, and the updater. Local Git operations do not need Tor.

If Tor is unavailable or cannot reach the endpoint, fail without silently using a direct socket, local destination DNS, another proxy, or another transport. Preserve HTTPS hostname and SSH host-key verification. If an ordinary Git remote requires authentication, use only its owner-selected credential; Tor does not hide the account from that remote. Git preferences cannot weaken the [updater's separate Tor-only, no-identifiers policy](../../network/UPDATE_METADATA_PRIVACY.md).

This is a design requirement. Require fixture evidence for fresh isolated streams and no direct fallback, then separately qualify supported remotes before declaring readiness.

## Verified scope

The Windows CLI can verify the published Ed25519 commit
`d2bc51bf3124edb227732f5bd16bbfbc1acd2b01` with its public allowed-signers
file and the explicit experimental SSH switch. The supported Ed25519 file
contains one literal principal and one unconditional public key. External
OpenSSH verification supplies the independent oracle. Protected Ed25519
commit creation from Windows still requires an integrated signer provider.

Windows status reads the private HEAD and index of a registered linked checkout
and the common refs and objects. The linked status path checks the local drive
layout, reciprocal gitdir record and commondir before opening the shared
repository. On native Windows, stage/add can write the private index. For a protected fixture commit, the owner starts fixture-linked-session and grants a commit request for the fixed fixture-linked branch in the registered sibling checkout. The broker signs its private staged tree and parent. Run mrml-git -C PATH commit --verified-dual BRANCH COMMIT TRUSTED_SSH TRUSTED_PQ to verify both signatures and activate that exact tree and parent under lock. Other linked mutation commands continue to require implementation.

For machine-readable status, use `status --porcelain=v1 -z` in a primary or
registered linked checkout. The command emits NUL-terminated records with
unquoted paths relative to the worktree root. Add `--untracked-files=all` to
list individual untracked files, or use `--untracked-files=no` (`-uno`) for
tracked changes only. The repository-local `status.showUntrackedFiles` sets
the default for porcelain and `status --short --branch`. An explicit
porcelain option takes precedence. Use `--porcelain=v2` for ordinary
tracked and untracked records with full object IDs and file modes.
In primary and registered linked checkouts, ordinary porcelain v2 text reports paths
relative to the invocation directory. With `-z`, paths are relative to the
checkout root.
The porcelain v2 status pathname scope remains ASCII in both output modes.
Add `--branch` for branch and supported upstream headers and `-z` for
NUL-terminated records. In the porcelain v2 branch profile,
`--no-ahead-behind` compares verified tips without walking their histories.
Equal tips report `+0 -0` and different tips report `+? -?`.
In ordinary porcelain v2 branch status, `--show-stash` adds a `# stash N`
header for a nonempty, contiguous stash reflog whose final entry matches the
verified stash tip. The reader uses the existing repository paths, up to 64 KiB
and 256 entries. With an absent or empty reflog, status omits the header.
`--show-stash` can be combined with `--no-ahead-behind` in this profile, with
text or NUL-terminated records.
The existing repository, index, path, and
configuration checks apply. For exact staged renames, explicitly use
`status --porcelain=v2 -z --find-renames=100%`. This profile pairs identical
blobs within the existing bounds. With `--branch --no-ahead-behind`, the
explicit exact-rename mode also supports text output, with destination and
source paths separated by a tab. Use `status --porcelain=v2 -z --no-renames`
to report independent staged additions and deletions. If both flags are
supplied, the explicit exact-rename mode takes precedence in either order.
Exact-rename status reports unmatched staged additions and deletions as
independent records. Default status still refuses mixed staged additions and
deletions. On Linux, porcelain v2 with NUL output reports ordinary
unresolved root-level non-executable files as `u` records after the ordinary
tracked rows during a single-head merge. An absent stage has a zero mode
and object ID. The worktree lookup verifies the exact child or its absence.
Windows continues to refuse conflict status pending an exact-child guard.
Exact-rename status, other output formats, nested conflicts, conflict paths
that control attributes or ignores, and submodules remain outside the Linux
conflict profile. Ambiguous exact pairs, repository rename settings, and
similarity options are refused before output.

Run packages/tools/git/tests/windows/signing-session.ps1 -LinkedWorktree -Format sha1 and repeat with sha256. The fixture records the primary index, HEAD, pending files and an unrelated branch before staging. It also checks stale staged content, duplicate branch ownership, filename case aliases and competing locks. Coverage is limited to attached, exactly spelled loose branches, ordinary files and index v2/v3 with supported flags and cache-tree metadata. This operation does not append reflogs. Desktop Handoff, abrupt power loss and general-purpose signer enrollment need separate tests.

For Linux archive tests, check every ancestor of the private fixture directory,
including the filesystem root. The archive validator rejects a non-sticky,
group- or world-writable ancestor. In the Arch WSL environment, all three
affected tests failed on both the base and the object-format checkpoint with
a mode-0777 root. Each passed on both revisions in a disposable mode-0755
root with a mode-1777 /tmp and the same binaries.

## Reversible cutover

Keep the official executable installed. Record its absolute path and existing
per-tool settings. After every required check passes, select the candidate by
absolute path in one disposable consumer and observe the executable actually
launched. Compare status, both indexes, refs, signatures and integrity. If a
check fails, stop writes, preserve the fixture and logs, restore the recorded
per-tool selection and recheck the same repository with the original executable.
Obtain owner approval before changing a production consumer.

### Repeated authenticated dual publication

Build the Windows Git release package, then run the following from the checkout root.

```powershell
node packages/tools/git/tests/windows/https-negotiation.cjs --dual
```

The fixture creates an ephemeral HTTPS bearer, a loopback TLS endpoint, disposable SHA-1 and SHA-256 bare repositories and an independently enrolled fixture signing identity. The native client runs with only Windows System32 on its process PATH. Stock Git serves receive-pack and upload-pack as the independent endpoint, reads the resulting refs, runs fsck and verifies the Ed25519 commit signature. Node crypto separately verifies the ML-DSA-65 signature over the binding reconstructed from the received commit bytes. The test requires Node with ML-DSA context support.

With the experimental SSH gate enabled and the repository's HTTP credential provider set to standard-input, `publish-dual` takes the remote name, short branch name, exact signed commit, expected old branch and notes IDs, and trusted SSH and ML-DSA public key files. Use all-zero IDs for absent refs. It sends one atomic receive-pack transaction for a single child commit and its corresponding new flat proof note. Both old IDs must match. A rejected note, stale lease or missing atomic capability must leave both remote refs intact. When the response is incomplete, the client reads both remote refs from one authenticated receive-pack advertisement. The proposed pair confirms publication. The expected old pair reports unchanged. Any other pair or failed readback reports an unknown outcome. The client makes no automatic second write. For an unknown outcome, restore read access and verify both refs before issuing any new publication.

`fetch-dual` takes the remote name, short branch name and the two trusted public key files. It imports the advertised pair into the object database and prints both verified IDs. Local branch and worktree activation remain separate operations. This fixture covers a headless broker identity, authenticated loopback endpoints, initial and follow-up publication, connection loss before and after application, denied readback, and preservation of both proof notes. Production signers, arbitrary server capability profiles, multi-commit updates and working-tree cutover require separate evidence.

## Two-mirror verification fixture

Run `mrml-git verify-mrml --fixture-mirrors BASE TIP BRANCH MAILBOX SSH_KEY COMMIT_PQ_KEY LOG_PQ_KEY NEW_STORE_A NEW_STORE_B URL_A URL_B` with the experimental SSH gate enabled. Supply each mirror’s independently provisioned 64-hex bearer credential on its own standard-input line, in endpoint order. The fixture requires distinct loopback HTTPS endpoints. Use fresh paths under an owner-controlled directory for the two downloaded object stores. They remain available for inspection. The verifier never activates the downloaded worktrees or runs a signer.

The public `verify-mrml --mirrors` form requires the experimental SSH gate and then reports that public mirror verification requires an authorized fresh Tor stream per connection. It returns before opening a connection. `verify-mrml --discover-public` reports the same prerequisite for public discovery. GitLab remains the advertised backup source mirror in the [project README](../../../README.md). A production cutover to Gitd remains pending.

For the loopback fixture, supply independent local signer roots and an exact series selection. The verifier authenticates the mailbox, compares the fetched original commit bytes for every entry through each advertised tip, and verifies both original signatures using each mirror’s own notes. A prefix, fork, missing proof, invalid signature or incomplete comparison returns an error. A tip descending beyond the covered manifest needs a newer manifest. Without a cadence check, a successful comparison reports historical agreement at the selected tip and freshness unknown.

On Windows, run `node packages/tools/git/tests/windows/https-negotiation.cjs --mirrors` from the checkout root after a native release build. Both endpoints use disposable bearer credentials and a fixture-local CA. Stock Git provides and inspects the bare server fixtures. The native verifier runs with stock Git absent from PATH.

`am --verified` authenticates the original history and refuses application until a fresh authorized dual signer is available. For interoperability tests only, `-C NEW_DIRECTORY am --disposable-unsigned` permits a root series in a new local repository. Its reconstructed commits are unsigned. The command rejects an existing destination.

## Checking the daily publication window

For the loopback fixture, use `verify-mrml --cadence OWNER_PUBLIC_KEY ANCHOR system --fixture-mirrors …` with the fixture arguments above, including both loopback URLs. The public `--mirrors` form still requires an authorized fresh Tor stream per connection. The owner public key is a separately pinned 32-byte Ed25519 key. `none` in the anchor position requests historical verification with unknown freshness. A numeric UTC Unix time is accepted only by the loopback fixture profile. A stale publication prints “No new verified commit from the author in the past 24 hours.” and preserves a successful historical comparison. A mismatched pin, invalid signature or malformed policy fails cadence verification. Mirror disagreement has its own failure and reports unknown freshness.

The cover may insert a block immediately before the original mailbox manifest. Start with `MRML cadence cover v1\n`, append the following two signed records, then append `End MRML cadence\n`. Each record uses UTF-8, LF, canonical decimal integers and lowercase hex. Sign the exact record bytes including its version header and final LF with the pinned owner key. Append the appropriate signature line after each record. Neither record enters a Git tree or commit message.

```text
MRML cadence policy v1
mirror-a <exact first URL>
mirror-b <exact second URL>
ref refs/heads/<branch>
commit-ssh-sha256 <digest of trusted SSH file bytes>
commit-pq-sha256 <digest of commit ML-DSA public key>
log-pq-sha256 <digest of log ML-DSA public key>
version <positive version>
activation-commit <exact independently anchored prior commit>
activation-utc <UTC seconds>
expires-utc <exclusive UTC seconds>
interval-seconds 86400
exception <inclusive start> <exclusive end>
policy-signature <128 hex characters>
MRML daily publication v1
policy-sha256 <digest of unsigned policy bytes>
mailbox-sha256 <digest of entire original authenticated mailbox without cadence block>
commit <exact selected descendant tip>
issued-utc <UTC seconds>
expires-utc <issued plus 86400>
publication-signature <128 hex characters>
```

Omit the exception line for uninterrupted cadence. Multiple windows must be ordered, finite, nonoverlapping and inside the policy lifetime. An exception may start only after or at independent policy observation. Each publication covers a content-changing commit already verified against both mirrors. Author and committer timestamps play no part in the calculation.

The verifier reads an owner-selected anchor from an independent trusted source. The anchor pins the exact policy and publication, including the activation checkpoint. Its `clock-floor` is the trusted UTC high-water mark supplied for the current verification. The authority supplying this file must preserve monotonic versions, publication identity per commit and the highest previously observed clock. Keep it outside repositories, obtain updates independently of the mirrors, and publish updates atomically. An old backup of the anchor cannot establish rollback protection. This command never initializes, replaces, or advances the anchor. Renewing the anchor and protecting the verifier clock are external responsibilities.

```text
MRML independent cadence anchor v1
policy-sha256 <independently obtained digest>
publication-sha256 <independently obtained digest>
policy-observed <UTC seconds when this policy was independently pinned>
clock-floor <trusted monotonic observation floor>
```

## Offline object-format migration fixture

Run `mrml-git migrate-sha256 plan SOURCE SSH_PIN PQ_PIN` first. It writes the deterministic LF-terminated UTF-8 mapping to stdout and reads the exact SHA-1 source root without activating a worktree, contacting a remote or starting a signer. Capture stdout byte-for-byte. Review the HEAD, every supported ref and every reachable object row, including its Git SHA-256 digest over the original object header and bytes. Sign those exact mapping bytes with an independently authorized disposable Ed25519 migration identity. Use its raw 32-byte public key and raw 64-byte signature.

`migrate-sha256 fixture SOURCE NEW_BUNDLE MAP SIGNATURE ATTESTOR_PIN SSH_PIN PQ_PIN` recomputes and checks the mapping before reserving a fresh absolute destination in an existing owner-controlled directory outside a repository. Use an ordinary local filesystem. The final component accepts ASCII letters, digits, spaces, hyphens and underscores. A successful run publishes `verified/` with separate `original/.git` and `converted/.git` object stores, the mapping and the detached migration signature. Both stores are configured bare. No file content or symlink is checked out. An interrupted process may leave an unpublished `pending/` directory. Retry with a different new destination. This is a process-interruption fixture; power-loss durability has not been established.

`migrate-sha256 verify BUNDLE ATTESTOR_PIN SSH_PIN PQ_PIN` works without the source. It reconstructs the mapping from the archive, verifies the independently pinned attestation, and checks the converted refs and object contents. `migrate-sha256 verify-log BUNDLE ATTESTOR_PIN BASE ORIGINAL_TIP MAILBOX LOG_PQ_PIN SSH_PIN PQ_PIN` additionally verifies a supplied v1 signed mailbox log and both original signatures for every covered commit in the archive. Keep any such mailbox separately. All rewritten SHA-256 commits are unsigned. The migration attestation authenticates the old-to-new mapping and the preserved original bytes.

The bounded profile covers symbolic HEAD, branches, lightweight and unsigned annotated tags, ordered merge parents, regular/executable blobs, nested trees and symlink payloads. The original ML-DSA proof notes and their reachable history remain under their exact original ref in the SHA-1 archive. Unreachable objects, reflogs, working files, indexes, configuration and hooks are outside the archive. The planner rejects unsupported refs, noncanonical modes, unmapped gitlinks, extended commit headers, signed tags, unsupported names and alternate/shared or shallow layouts. Planning and conversion refuse an in-progress merge, cherry-pick, revert, rebase, sequencer operation or bisect before creating a destination. A signed source commit requires valid pinned Ed25519 and ML-DSA proofs. The reader limits graph depth to 128 and source payloads to 32 MiB. This fixture does not issue new commit signatures, create remote repositories or convert a live repository.

Run `node packages/tools/git/tests/windows/migration.cjs` after the native Windows release build. The fixture uses stock Git for setup and independent inspection and removes it from the native process PATH.

## Reading committed signer bytes from a linked checkout

The commit-verification guide's `mrml-git show COMMIT:docs/keys/mrml-ssh-allowed-signers`
form reads the committed regular blob from a registered linked checkout.
It emits the original blob bytes and leaves pending worktree edits outside the
result. The Rust `shadow-selected-history.rs` fixture checks byte parity with
stock Git through `--linked-show`.

## Checkpoint save during edits

Native stash creation reads the existing regular index, HEAD spelling and resolved commit, and records a SHA-256 digest or confirmed absence for each tracked regular file. After constructing the candidate trees it rereads the tracked files, index and HEAD. Any observed difference or failed read aborts capture before returning a clean result or a stash ID. Intermediate objects may remain unreachable. A missing index is refused.

These are sequential observations. Edits reverted between observations, edits after a path's final read, and changes between native stash creation and the host's subsequent HEAD lookup or stash store can escape detection. A successful save identifies the captured Git content. It cannot certify that all files simultaneously had that content or that the checkout still matches it.

For a read-only HEAD lookup, the host tool's literal `mrml-git rev-parse HEAD`
uses the selected checkout's HEAD, including a registered linked checkout with
an attached or detached HEAD. This lookup does not determine whether the
checkout is clean or authorize saving a checkpoint. The Rust
`shadow-selected-history.rs` fixture checks stdout against stock Git with
`--rev-parse-head`.

## Inspecting the source of a checkpoint

Run `mrml-git -C REPO stash inspect-checkpoint FULL_ID` for a retained dirty host checkpoint. The command checks the exact local retention ref, two-parent checkpoint and saved-index ancestry, and the types and encoding of both saved trees and their descendants. It prints the checkpoint, original base commit, staged tree and working tree IDs. Inspection reads no tracked files and leaves any interrupted operation and locks in place. It does not classify a recovery journal or assess the destination. Native restore remains disabled.


The host checks checkpoint object types with `git cat-file -t FULL_ID` before
accepting the clean HEAD or storing a dirty snapshot. Native `cat-file -t`
accepts exact object IDs in registered linked checkouts and reads their common
object store. The host requires a `commit` result. Native checkpoint creation
and rollback from a linked checkout require separate support. Use the Rust
`linked-checkpoint-kind.rs` fixture with absolute paths to stock Git, native
Git and a new scratch directory to verify the read-only check.

Local `mrml-git fsck --ref-graph` checks canonical byte ordering and unique names
in reachable trees. A directory sorts as though its name ends in `/`.
Continue to use stock Git for `git fsck --full --strict`.

## Worktree diff summary

Run `mrml-git diff --stat` for the index-to-working-tree summary, or append
`--` and one or more literal relative file or directory paths. Path selections
are relative to the working directory, including in a registered linked
checkout. The summary covers regular tracked files, deletions and binary byte
counts. Untracked and staged-only changes are outside this projection.

The bounded profile uses ordinary path names, supports MRML's root text/EOL
rules and rejects unsupported index entries, attributes, configuration,
pathspecs and output that would require graph scaling. A refusal prints no
summary. Run the standalone Rust `worktree-diff-stat.rs` fixture with absolute
paths to stock Git, the native release executable and a new scratch directory.
The fixture invokes stock Git as an oracle and leaves the native process PATH
empty.

For the staged summary from the recovery guide, use `mrml-git diff --cached
--stat` or `mrml-git diff --staged --stat`, optionally followed by `--` and
literal relative paths. The comparison uses the checkout's HEAD tree and its
private index, including detached HEAD and an empty base for an unborn branch.
It uses stored blob bytes for the statistics. The bounded profile refuses
revision arguments and selections containing both additions and deletions,
which can require rename detection. Run the Rust fixture with a fourth
argument of `--cached` for the staged comparison cases.

For machine-readable staged counts in an admitted checkout, use
`mrml-git diff --cached --numstat --no-renames`. Each text record contains
additions, deletions and the path, separated by tabs and terminated by LF.
Binary additions, changes and deletions emit `-` in both count fields.
The comparison uses the selected checkout's HEAD tree and staged blob
bytes. Later worktree edits do not affect those counts. The bounded
profile requires an explicit rename mode. Use `--no-renames` for separate
add and delete records, or `--find-renames=100%` for exact matches. An exact
text-file rename emits zero additions and deletions and a Git-style rename
label. Later edits to the destination do not affect the staged rename or its
counts.
Add `-z` for NUL-delimited records, or `--` and literal relative paths to
select entries. The fixture selector `--staged-numstat-text` checks these
counts against stock Git for SHA-1 and SHA-256 repositories.

On native Windows, the host can also run its literal `git diff` detail
command in a registered linked checkout. It uses that checkout's private
index and emits the existing MRML display format, with bounded output and
the same file and attribute checks as the summary. Run the Rust fixture with
`--linked-detail` for the focused stock Git comparison.

On native Windows, `mrml-git diff --cached` displays staged changes against
the selected checkout's own HEAD. It reads that checkout's private index
and compares stored blob contents, so unstaged edits to a staged file are
outside the result. Detail refuses mode changes and selections containing
both additions and deletions. Pass
`--cached-detail` to the Rust fixture to verify linked checkout behavior.

In a registered linked checkout on native Windows, `mrml-git diff HEAD`
compares the tracked working copy against that checkout's own HEAD. The
private index identifies tracked paths and the working copy supplies their
current contents. The bounded display refuses unsupported modes and mixed
additions and deletions that can require rename detection. Pass
`--head-detail` to the Rust fixture for the stock Git comparison.

For these linked detail commands, append `--` and literal relative file
or directory paths. Quote paths containing spaces. The staged form also
accepts `diff --staged -- PATH`. Pathspec magic, globs, and paths outside
the worktree are refused. Pass `--path-detail` to the Rust fixture for the
Windows path selection comparison.

## Mode-only changes in status

For ordinary tracked files, the staged column compares the index mode
with the HEAD tree mode. With `core.filemode=false`, working-tree
execute-bit changes are ignored and porcelain v2 uses the index mode
for a present regular file. On Linux with mode monitoring enabled,
status reads the owner execute bit and contents from the same admitted
file handle. The result uses the mode reported by that filesystem.
Windows status continues to refuse mode monitoring because the current
reader cannot establish the working-file execute bit for that profile.

## Literal tracked status selection

Use `status --porcelain=v1 --untracked-files=no -- PATH` with optional
`-z` to report one ordinary literal file or directory. The selector
is relative to the invocation directory. The output still names paths
relative to the checkout root. A directory selects only its descendants,
and a trailing slash requires a directory match. A missing selection
produces empty output. Globs, pathspec modifiers, upward traversal,
multiple operands, untracked selection, and other status formats are
outside this profile.

## Recovery status with a branch header

Run `mrml-git status --short --branch` from the root or an ordinary nested
directory of a supported checkout. It shows that checkout's branch, detached
HEAD, or unborn branch above the ordinary short file status. The scan covers
the whole checkout using its own HEAD and index. Displayed paths are relative
to the invocation directory. On Windows, the client checks the spelling
against the retained directory identity. It refuses ambiguous case matches.

For a committed checkout, the HEAD tree must be available in the
admitted object store. This includes the canonical empty tree. A
checkout whose commit refers to an absent empty tree is refused before
output. Stock Git can supply this tree implicitly.

For checkout-relative paths and a branch header, use
`status --porcelain=v1 --branch` with optional `-z`. In the NUL form,
`status --short --branch -z` emits the same bytes, including a NUL after
`##` and after each file record. Without `-z`, the short branch form
keeps its invocation-relative paths. Both new forms use the existing
ordinary status and upstream bounds. Additional short output modes and
mixing `--short` with `--porcelain` are outside this profile.

Use the same isolated configuration scope as the release status command.
Set `GIT_CONFIG_NOSYSTEM=1`, `GIT_ATTR_NOSYSTEM=1`, and
`GIT_CONFIG_GLOBAL=NUL` on Windows or `/dev/null` on Linux. Set
`XDG_CONFIG_HOME` to an existing private directory with an empty `git`
subdirectory. These settings are scoped to the invocation.

A checkout with a commit can also track an ordinary local branch through
`branch.<name>.remote = .` and one exact `refs/heads/…` merge setting.
Short and porcelain v1 branch headers report `[gone]` when that ref is
absent. Porcelain v2 still names the upstream and omits `branch.ab`.
For a present ref, the existing bounded ancestry check supplies the
counts. Ambiguous short upstream labels are refused before output.

For an ordinary configured upstream, the command reads the corresponding
local remote-tracking ref. It supports equal, ahead, behind, diverged, and
gone with one standard `refs/heads/*:refs/remotes/REMOTE/*` fetch mapping
and an unambiguous branch remote and merge ref. Counts use verified local
commit ancestry only, with a limit of 16,384 commits per side. The command
does not contact the remote. Custom or duplicate mappings, local-branch
upstreams, shallow history, alternate object stores, replacement refs,
grafts, and missing commit objects are refused.

In-progress merge, rebase, cherry-pick, revert, or bisect states are outside
the profile. The file status uses the existing bounded porcelain rules, so
conflicts and unsupported filters, path encodings, or rename detection also
cause refusal.

Run the Rust `shadow-selected-history.rs` fixture with absolute stock Git,
native Git, and fresh scratch paths followed by `--short-branch`.

The commit-verification guide uses `mrml-git rev-list --count COMMIT` to count
all commits reachable from the audited tip, including merge parents. The count
uses the selected checkout's refs and shared object store in a registered
linked worktree. A shared shallow marker causes refusal. The Rust
`shadow-selected-history.rs` fixture checks this through `--linked-count`.
The guide's separate full strict check still requires stock Git.

## Inspecting recent local history

Use `mrml-git log --format=%s --max-count=N [refs/heads/BRANCH]` to read
one subject per line in ordinary log order, with a decimal limit of
0 through 20. The default is the selected checkout's HEAD. An explicit
branch uses its full local ref name. The profile uses ordinary primary
and registered linked checkouts and refuses unsupported formats,
revision expressions, shallow history, and configuration overrides
before writing stdout.

Use `--format=%H%x09%s` in place of `--format=%s` to put the full commit
ID and a tab before the subject. After the format, supply exactly one count
as `--max-count=N`, `--max-count N`, `-n N`, `-nN`, or `-N`. Repeated count
options are refused before stdout, regardless of spelling. Add `-z` after the count to
terminate each record with NUL. Either fixed format accepts that option.
Use one `--skip=S` or `--skip S` immediately before or after the count to omit the
first `S` commits. Both numbers are nonnegative decimals, and their sum
must be at most 20. Skipping past the end succeeds with empty output.
Add one `--first-parent` after the count and any following skip option,
before `-z` or the branch operand, to follow only the first parent at each
merge. The same skip and count bounds apply to that chain.

The recovery guide's `mrml-git log --oneline --decorate -20` form
reads the current checkout's HEAD, including a registered linked checkout.
It shows the last 20 commits in default revision order with unambiguous
abbreviated IDs and local branch, tag and remote-tracking decorations.
Use `mrml-git log --oneline --decorate --max-count=N` to request between
1 and 20 commits with the same presentation and repository checks.
Larger counts, zero, and additional revision or path arguments are refused
in this recovery profile.
It accepts ordinary local loose objects and pack/index pairs and supports the
usual symbolic remote HEAD within the same remote's tracking namespace.
It uses default presentation and refuses customized log or abbreviation
settings, shallow history, replacement refs and unsupported object layouts.
It does not modify refs, indexes or working files.

For a names-only view of one exact local commit, run
`mrml-git show --name-only --format= --no-renames FULL_COMMIT_ID`.
The empty format suppresses the commit header, leaving one path per line.
Put `-z` before the full ID for literal NUL-terminated paths. Paths are
checkout-relative. A root commit compares against an empty tree, and a
single-parent commit compares against its parent. A moved file is reported
as a deletion and an addition.

This profile uses committed regular files in an admitted primary or
registered linked checkout. It accepts full IDs in the repository's SHA-1
or SHA-256 format. Merge commits, symbolic revisions, additional path
selection, other pretty formats and rename detection are outside this
profile.

For status codes and exact-content renames, run
`mrml-git show --name-status --format= --find-renames=100% FULL_COMMIT_ID`.
The same checkout, commit and path bounds apply. The output reports additions,
deletions, modifications and unambiguous exact renames. An `R100` record lists
the original path and then the destination path. By default, fields are
tab-separated and each record ends with a newline. Put `-z` before the full ID
to separate and terminate fields with NUL and emit literal supported path bytes.
This form requires the explicit 100% threshold. Merge commits, similarity-based
thresholds, and ambiguous rename matches are unsupported.

For a two-parent merge, place `--diff-merges=first-parent` after
`--format= --no-renames` in an explicit `show --name-only` or
`show --name-status` command. Supply the full merge commit ID. Put
`-z` immediately before the ID for NUL framing. Output is relative to
the first parent's tree, and a merge that leaves that tree unchanged
produces empty stdout. The same ordinary and registered linked checkout,
path and object bounds apply. The explicit form requires exactly two
parents. The `--first-parent` shorthand, combined or other merge modes,
octopus merges and rename detection are outside this profile. Existing
single-commit listing forms still refuse merges.

To compare two committed snapshots, use
`mrml-git diff --name-status --no-renames FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID`.
Both IDs must use the repository's full object format. Results are ordered by
checkout-relative path, with additions, deletions and modifications relative
to the first snapshot. Put `-z` before the IDs for NUL-framed output. This
compares the two selected trees directly and ignores the index and working
files. Revision expressions, path selectors, implicit merge-base comparisons
and rename detection are outside this profile.

For the unscoped two-commit `--name-status` and `--name-only` forms, put `--diff-filter=LETTERS`
after `--no-renames` and before any `-z`. Supply one or more uppercase
`A` (added), `D` (deleted), or `M` (modified) letters. For example,
`--diff-filter=AM` keeps added and modified paths in normal output order.
An empty selection exits successfully with empty stdout. This profile does
not accept exclusion letters, the all-or-none modifier, rename or copy
codes or combinations with path selectors or staged listing.

Use `mrml-git diff --name-only --no-renames FULL_FROM_COMMIT_ID FULL_TO_COMMIT_ID`
for just the changed paths. Put `-z` immediately before the IDs for
literal NUL-terminated paths. The same full-ID and checkout rules apply.
Equal snapshots produce empty output. A moved file appears as two paths.

Both commands also accept one literal file or directory after
`--`. The selector is relative to the current directory inside the checkout,
including the effective directory selected by `-C`. Output paths remain
checkout-relative. A selector with no changed paths produces empty output.
Use a slash-separated path, for example:

```text
mrml-git diff --name-only --no-renames FROM_COMMIT TO_COMMIT -- nested/
mrml-git -C nested diff --name-status --no-renames -z FROM_COMMIT TO_COMMIT -- "café.txt"
```

Replace both operands with full IDs. This form keeps the same tree limits
and accepts a single file or directory selector up to 4,096 bytes. Patterns,
pathspec magic, traversal and multiple selectors are outside this profile.
Name-status retains the status field followed by a tab in LF mode or a NUL
in `-z` mode, followed by the checkout-relative path.
With a literal file selector from a primary checkout subdirectory, both
two-commit name forms were checked with `café note.txt` in SHA-1 and
SHA-256 fixtures. With default quoting, LF output uses
`"nested/caf\303\251 note.txt"`. With `-z`, the checkout-relative path
`nested/café note.txt` is literal UTF-8 followed by NUL.
A trailing slash selects descendants only. Without it, the selector also
includes a file at that exact path if the path is a file in one commit and
a directory in the other. A neighboring path that merely shares the same
text prefix is excluded.

## Exporting a local ref inventory

The offline fetch fixture consumes the fixed inventory form
`mrml-git for-each-ref "--format=%(refname) %(objectname)" refs/heads/ refs/tags/`.
It emits one ref name, one space and one full SHA-1 or SHA-256 object ID per
line, sorted by ref name. The optional selectors match literal ref paths or
namespace prefixes. Overlapping selectors emit each ref once. An empty
selection succeeds with empty output. For a names-only list, use
`mrml-git for-each-ref "--format=%(refname)" refs/heads/ refs/tags/`.
It emits one full ref name per line and applies the same selectors and
object validation. Put one `--count=N` or `--count N` immediately after either format
to emit at most the first N selected rows. Zero keeps all rows. The full
selection is still checked against the same validation and resource limits.
Use `--format=%(refname) %(objectname) %(objecttype)` as one argument
to append the verified direct object type. An annotated tag reports
`tag`, while a lightweight tag reports the type of its target.

This read-only profile uses the existing ref and object checks for ordinary
primary and registered linked checkouts. It accepts up to 64 selectors,
1,024 selected refs, 1 MiB of output and 64 MiB of decoded object data.
Unsupported formats, glob patterns, and invalid selected objects fail before
output. It does not peel annotated tags or verify signatures or ancestry.

Use the [stock parity audit](REF_REPORT_AUDIT.md) to compare the local ref
reports and quiet exact verification with stock Git.

## Listing Windows worktrees during recovery

Run `mrml-git worktree list --porcelain` from the primary checkout or a
registered linked checkout. This read-only form lists the primary and
registered same-drive local Windows worktrees, including attached, detached,
unborn and locked entries. It checks each present checkout's reciprocal
registration and reports a missing checkout or marker with Git's
`prunable` line. It leaves the registration in place.

The profile requires ordinary absolute paths and a readable registry. It
refuses ambiguous names, reparse points, alternate-drive registrations and
inconsistent metadata. Lock reasons are single-line printable ASCII.
The command describes observed metadata and does not guarantee a future
prune would be safe.

For a script that needs the shared metadata path, run
`mrml-git rev-parse --path-format=absolute --git-common-dir` from the primary
or a registered linked checkout, including a directory inside either checkout.
The command prints one absolute path followed by LF. In a linked checkout,
`--absolute-git-dir` instead reports its private administrative directory.
The common-directory query uses ordinary checkout discovery and refuses bare
stores, path overrides, and unsupported registrations before printing a path.

From the registered linked checkout, use both commands to record the shared
metadata directory and inventory a literal ref selection:

```text
mrml-git rev-parse --path-format=absolute --git-common-dir
mrml-git for-each-ref "--format=%(refname) %(objectname)" refs/heads/main
```

Run the second command from that same checkout so it uses the registered
checkout's normal discovery. For an exact ref lookup, use the row whose
first field equals the full refname. Preserve a successful empty result as
an empty selection and handle a nonzero exit before consuming output. The
two commands are separate observations of local metadata.

## Reporting a location within a worktree

Run one query at a time with `mrml-git rev-parse --show-prefix`,
`mrml-git rev-parse --show-cdup`, or
`mrml-git rev-parse --is-inside-work-tree`. Each command writes one
LF-terminated line from the root or an ordinary nested directory of a
primary or registered linked checkout. The prefix uses forward slashes
and includes a trailing slash below the checkout root. The upward path
contains one `../` per directory level. Both path queries emit an empty
line at the root. The worktree check emits `true` after admission.

Use `mrml-git rev-parse --is-inside-work-tree --show-prefix` to report both
values from one checkout lookup. Either order is accepted, and the two
LF-terminated lines follow the requested order. At the root, the prefix
line is empty.

Use `mrml-git rev-parse --show-cdup --show-prefix` when a script needs both
the upward path to the checkout root and the prefix back to the current
directory. Either order is accepted. The two LF-terminated lines follow the
requested order and are both empty at the checkout root.

The profile refuses bare stores, private Git metadata directories,
unsupported registrations and repository environment overrides before
printing a line. Stock Git's `false` result outside an ordinary worktree
and other multi-query invocations are outside this profile.

### Reporting the checkout root and prefix together

Use `mrml-git rev-parse --show-toplevel --show-prefix` to get the absolute
root and slash-terminated prefix from one lookup of an admitted primary
or registered linked checkout. Either order is accepted. The two
LF-terminated lines follow the requested order, and the prefix line is
empty at the root. With `-C` targeting a nested directory in a linked
checkout, the root is that checkout's root and the prefix is relative
to it. The pair follows the same checkout and configuration restrictions
as the prefix query.

For this pair, two leading `-C` options can select a subdirectory in one
invocation. Give an absolute directory first and a nonempty, slash-separated
relative path second. On Windows, use an absolute local drive path first.
A `.` component in the second path is normalized by checkout discovery.
The second path uses ordinary components without parent traversal.

```text
mrml-git -C "ABSOLUTE_LINKED_CHECKOUT" -C "nested space/./café" rev-parse --show-toplevel --show-prefix
```

The prefix for this example is `nested space/café/`. An empty `-C` also
acts as a no-op before or after one absolute directory for this pair:

```text
mrml-git -C "" -C "ABSOLUTE_LINKED_CHECKOUT/nested space/café" rev-parse --show-toplevel --show-prefix
mrml-git -C "ABSOLUTE_LINKED_CHECKOUT/nested space/café" -C "" rev-parse --show-toplevel --show-prefix
```

The pair requires an absolute anchor. Two empty arguments and an empty
first argument followed by a relative path are refused. Stock Git can
reset the location with a second nonempty absolute path after checking the
first directory. This profile refuses that reset and parent traversal.
Other invocations retain the existing global option handling.

## Listing cached index entries

From the root of an ordinary primary or registered linked checkout,
use `mrml-git ls-files [--cached] [--stage] [-z]`. The default and
`--cached` (or `-c`) list recorded paths. `--stage` (or `-s`) prefixes
each path with its mode, full object ID and stage number. This includes
ordinary regular-file entries at stages 1 through 3. Names are quoted
in text output according to the checked local `core.quotePath` setting,
which defaults to enabled. With `-z`, names are literal UTF-8 and each
record ends with NUL.

The listing reads the validated private index and does not open the
listed objects or files. This profile supports index versions 2 and 3,
regular file modes, ordinary checked paths, and the optional TREE
extension. It refuses index overrides, other index layouts, pathspecs,
and direct bare or administrative paths before output. The existing CI
suffix-filtered NUL and EOL queries remain separate forms.

## Reading an exact staged blob

Use `mrml-git ls-files --stage -z -- PATH` at the primary checkout root to
request one ordinary repository-relative file. A matching stage-zero entry
prints one NUL-terminated row with its mode, full object ID, stage and exact
name. An absent path succeeds with empty output. Directory selections, glob
or magic syntax, linked checkouts and a matching unmerged entry are refused.
The query reads the index, so unstaged file edits have no effect.

Use `mrml-git ls-files --stage -z` at the checkout root to find the
full object ID recorded for a staged path, then run
`mrml-git cat-file -p FULL_BLOB_ID` in the primary checkout to read the
blob's original bytes. This reads the selected object from the local
store even if the working file was edited after staging or the branch
has no commits. It preserves NUL bytes, invalid UTF-8 and the absence
of a final newline.

For blobs containing invalid UTF-8 the query requires an exact full ID,
the checked local object store and a 16 MiB output limit. Ref selectors
for binary content, object-store overrides and larger binary outputs
are refused before stdout. Other object types keep their existing
display behavior.

In the same primary checkout, use
`mrml-git cat-file -s --exact-blob FULL_BLOB_ID` to print the verified
blob's decoded length as one decimal line without printing the bytes.
The opt-in form reads and verifies the local blob before reporting a
length. It accepts full SHA-1 or SHA-256 blob IDs up to 16 MiB and
refuses refs, abbreviated IDs, other object types, and linked checkouts.
The existing `mrml-git cat-file -s OBJECT` keeps its ordinary behavior,
including `-s HEAD`. For an accepted blob, the opt-in form's output
matches stock `git cat-file -s FULL_BLOB_ID`.

Use `mrml-git cat-file blob FULL_BLOB_ID` to emit the verified blob's
exact bytes without adding a newline. This form uses the same primary
checkout, exact-ID, object-type and 16 MiB limits as the opt-in size query.

Use `mrml-git cat-file -e FULL_OBJECT_ID` to verify that a full local
SHA-1 or SHA-256 ID names a readable blob, tree, commit or annotated
tag. Success returns status 0 with empty stdout. The command verifies
the object itself, including an annotated tag's own ID. Branch names,
abbreviations and revision expressions are outside this form.

Use `mrml-git cat-file --batch-check` in an ordinary primary checkout
with loose objects or ordinary local pack/index pairs and no replacement
refs. Provide
one full native SHA-1 or SHA-256 hexadecimal ID per LF-terminated stdin
record, then close stdin. Results preserve order and repetitions. A
verified object gives `<object-id> <type> <size>` with a decimal decoded
byte count. Found IDs use lowercase, and an absent ID gives the input
spelling followed by ` missing`. Each output record ends with LF. An
incomplete inventory or an unreadable or unverifiable requested object
fails the batch before any output.
Annotated tags are checked as objects without dereferencing. Loose and
packed objects can appear together in one request.

Use `mrml-git cat-file --batch-check -Z` to replace the LF terminator with
NUL in both stdin and stdout. Every ID must have its final NUL before EOF.
The row fields, input and output bounds, and preflight rules are identical
to the LF form. Lowercase `-z` is outside this profile.

The command accepts up to 64 records, each at most 64 ID bytes, with
4,160 input bytes and 6,144 output bytes per call. Inventory scans allow
at most 4,096 entries per directory. Loose files retain the 256 MiB
encoded-file read limit. Up to 32 pack/index pairs are admitted, with a
64 MiB read limit for each pack and index file. The command verifies
every pair and shares a 64 MiB expansion limit across loose and packed
objects per call. Bare and linked repositories, alternate object stores,
revision and ref expressions, arbitrary batch format strings, filters
and mailmap are outside this profile.

For scripts that need type and size without the ID on successful rows,
use `mrml-git cat-file "--batch-check=%(objecttype) %(objectsize)"`.
This exact format uses LF records. A found object emits `<type> <size>`
and a missing object retains the usual `<input> missing` row. Full IDs,
mixed local storage, and preflight and byte limits are the same as for
the default metadata command.

Use `mrml-git cat-file --batch` for the same full-ID selections when
you also need the stored bytes. The default header is
`<object-id> <type> <size>` followed by LF, exactly `<size>` raw
payload bytes, and one framing LF. The size excludes the framing LF.
For a missing ID, stdout contains only `<input> missing` and LF.
Request order and duplicate rows are preserved. Binary blobs,
commits, trees and annotated tags are returned as verified bytes,
with no tag peeling or text conversion.

Use `mrml-git cat-file --batch -Z` for NUL-terminated input IDs, output
headers, and payload trailers. Read exactly the number of payload bytes
declared in each successful header, then consume one NUL. Payloads
can contain literal NUL and LF bytes. An empty object still has a
payload trailer. A missing ID has only its header and terminating NUL.

The same local storage, input, record and decoding limits apply. The
payload limit is 1 MiB per object, and total framed output is capped
at 4 MiB. The full batch is validated before stdout. The command
accepts only the optional `-Z` argument. Custom formats, filters,
mailmap, ref or revision resolution and follow-on batch commands are
outside this profile.

Use `mrml-git cat-file --batch-command` for mixed metadata and payload
requests. Each stdin line is `info FULL_ID` or `contents FULL_ID`,
with one separating space and a final LF. Use the repository's full native
SHA-1 or SHA-256 IDs, then close stdin. The command validates the whole
batch before stdout. Both commands emit the usual object header.
`contents` adds exactly the declared raw bytes and one LF; `info`
ends after its header. Missing objects emit only the usual missing row.
Add `-Z` to use NUL instead of LF for request delimiters, header
terminators and payload trailers. Payload bytes are literal, so use the
header's byte count even when the payload contains NUL or LF. Empty
stdin yields zero output bytes with either delimiter.

The local object and checkout rules are the same as for batch reads.
Up to 64 requests and 4,736 input bytes are accepted. The 1 MiB
per-object payload limit applies to `contents` requests, and the total
framed output limit is 4 MiB. Format overrides, buffering and flush
commands, ref expressions and arguments other than `-Z` are outside
this profile.

## Listing direct entries of a single tree

From an ordinary primary checkout root, use
`mrml-git ls-tree -z FULL_TREE_ID` with the full SHA-1 or SHA-256 ID
of a checked local tree. The listing emits one record per direct entry
in stored tree order. Each header contains the six-digit octal mode,
type and full ID. A tab precedes the literal UTF-8 name and a NUL ends
the record. Regular files, executable files and direct subtree rows
are supported. Types describe the recorded modes. The query does not
open any listed child object or working-tree file.

Use `mrml-git ls-tree -z FULL_TREE_ID -- NAME...` to select 1 to 64
direct entries by exact name. Each name is case-sensitive, at most
255 UTF-8 bytes, and uses letters, numbers, spaces, dots, hyphens or
underscores. Records follow stored tree order, regardless of argument
order. A repeated name emits one record, and absent names emit none.
A selected directory produces one tree record without listing its
contents. Use `mrml-git ls-tree FULL_TREE_ID -- "release notes.txt" assets`
for the same selected mode, type, ID and name rows with LF terminators.
The LF form accepts printable ASCII names that need no quoting. Use
`-z` before the full tree ID for literal UTF-8 names and NUL terminators.
Nested paths, glob patterns, pathspec modifiers and pathspec environment
overrides are outside these direct record forms.

Use `mrml-git ls-tree -d FULL_TREE_ID` to list only direct subtree
rows. For a packaging checklist, use
`mrml-git ls-tree -d --name-only FULL_TREE_ID -- assets resources`.
Place `-d`, optional `-z`, and at most one projection
(`--name-only`, `--object-only`, `--long` or `-l`) in any order
before the full tree ID. Separate literal names with `--` after the ID.
The output follows tree order and uses the same LF name restrictions
and NUL framing as the corresponding direct projection. A selected
file contributes no row. The listing uses the parent tree's directory
entries without opening the listed subtrees or walking their contents.

Use `mrml-git ls-tree --name-only FULL_TREE_ID` for one name per LF
record. Text output accepts printable ASCII names that need no quoting,
including spaces. Add `-z` with `--name-only` for literal UTF-8 names
and NUL terminators. Append `-- NAME...` in either form to select
direct entries using the same names, ordering and limits as the NUL
record form. For a local packaging checklist, run
`mrml-git ls-tree --name-only FULL_TREE_ID -- "release notes.txt" assets`.
The output lists matching entries in tree order, including the directory
name itself when present.

Use `mrml-git ls-tree --object-only FULL_TREE_ID` for full object IDs,
one per direct entry in the same order, each followed by LF. Repeated
IDs are preserved. Use `--object-only -z FULL_TREE_ID` for the same
IDs with a NUL after each one. Append `-- NAME...` in either form
to select literal direct entries. Each matching entry emits one ID,
so distinct names can emit the same ID. An empty tree or selection
emits no bytes.

Use `mrml-git ls-tree --long FULL_TREE_ID` or `-l` to add a
right-aligned byte size to each file row and a dash to each subtree
row. This form reads local file blobs with a 16 MiB total decoded
byte limit. Text output accepts printable ASCII names that need no
quoting, including spaces. Add a separate `-z` before or after the
long flag for literal UTF-8 names and NUL terminators. Append
`-- NAME...` in either form to select literal direct entries in stored
tree order. For a text size check, use
`mrml-git ls-tree --long FULL_TREE_ID -- "release notes.txt"`.
Text selection retains the printable-name rule above. For example, a local packaging check can read the stored size
of a release note and confirm an asset directory is present with
`mrml-git ls-tree --long -z FULL_TREE_ID -- "release notes.txt" assets`.
The script receives NUL-terminated rows and a dash for any subtree.
If no names match, stdout is empty. Other output selectors and custom
formatting cannot be combined with this form.

These forms accept trees up to 1 MiB. Commit and tag IDs, abbreviated
IDs, ref names, links, submodules, nested working directories, pathspecs
and recursive combinations are outside this profile. Existing text
and recursive review forms are separate. In the ordinary text `ls-tree`
form, non-ASCII names use Git's quoted UTF-8 byte escapes by default.
With `core.quotePath=false`, an ordinary UTF-8 name such as
`café note.txt` is displayed literally.

## Reporting fixed Git metadata paths

Use `mrml-git rev-parse --git-path` with one of `HEAD`, `index`,
`logs/HEAD`, `ORIG_HEAD`, `MERGE_HEAD`, `MERGE_MSG`, `MERGE_MODE`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, `sequencer`, `config`, `objects`, `refs`, `packed-refs`, `shallow`, or `info/exclude`
from an ordinary primary or registered linked checkout. `HEAD`, `index`,
`logs/HEAD`, `ORIG_HEAD`, `MERGE_HEAD`, `MERGE_MSG`, `MERGE_MODE`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, and `sequencer` use
the checkout's private Git directory.
The other selectors, including
`objects`, `packed-refs`, `shallow`, and `info/exclude`, use the common Git directory.
Use `info/exclude` to locate the shared repository-local ignore file.
By default the path is relative to the effective working directory in a
primary checkout and absolute in a linked checkout. Put
`--path-format=absolute` or `--path-format=relative` before
`--git-path` to select the output format explicitly. The effective
working directory includes any supported `-C` location.

The reported path is a logical location. The command does not check
whether the selected entry exists or resolve links at that entry. Use
`rev-parse --is-shallow-repository` to check whether history is shallow. The path query
refuses other selectors, combined queries, repository and index overrides,
and direct bare or administrative paths before output. Other operation
markers such as `AUTO_MERGE`, `MERGE_AUTOSTASH`, and `SQUASH_MSG` remain
outside the fixed selector list.

## Reporting repository formats

Run `mrml-git rev-parse --show-ref-format` as a single query from an
ordinary primary or registered linked checkout. It reports one
LF-terminated `files` line after checking the shared repository layout
and configuration. A nested directory or an effective `-C` location
can select the checkout. Ref storage extensions and configuration includes,
direct admin or bare paths, and repository environment overrides are
outside this profile. The query doesn't enumerate refs.

The existing `--show-object-format` query accepts no suffix or exactly
`=storage`, `=input`, or `=output`. The admitted single-format repositories
report one `sha1` or `sha256` line for each spelling.

## Checking shallow metadata

Use `mrml-git rev-parse --is-shallow-repository` as a single query in
an ordinary primary or registered linked checkout. It checks the common
Git directory and writes `false` after confirming that the canonical
`shallow` entry is absent. A plain marker containing exact, nonzero IDs
of the repository's hash format produces `true`. This is a metadata
observation and does not verify object existence or history completeness.

Empty markers, unreadable or non-plain entries, alternate spellings,
oversized metadata, repository environment overrides, and direct bare
or administrative paths are refused before output. Stock Git treats an
empty marker as shallow. This profile requires at least one valid ID.

## Querying a symbolic HEAD

From an ordinary primary or registered linked checkout, use `mrml-git
symbolic-ref HEAD` for the full local branch ref, including an unborn
branch. `--short` reports the branch name when it is unambiguous.
`-q` or `--quiet` makes a detached HEAD return status 1
with empty stdout and stderr. Without quiet mode, a detached HEAD
returns status 128 and a diagnostic. An unborn linked checkout must
satisfy the existing registration and index checks.

Shortening conservatively refuses competing ref names and names that
match existing administrative entries. The profile also refuses recursive symbolic refs,
non-HEAD operands, ref changes, bare repositories, direct Git metadata
paths and repository environment overrides.

## Abbreviating the HEAD revision

`mrml-git rev-parse --abbrev-ref HEAD` prints the unambiguous
local branch name for a verified attached HEAD and `HEAD` for a
verified detached commit. `--abbrev-ref=strict` and
`--abbrev-ref=loose` accept the same unambiguous names. The HEAD
operand must come last.

On an unborn branch the default query prints `HEAD`, reports the
missing revision on stderr, and exits 128. `--verify` keeps stdout
empty and exits 128 with a diagnostic. With `--verify`, `-q`
or `--quiet` makes that failure silent with exit 1. Quiet mode
without `--verify` leaves the default behavior in place.

This profile refuses ambiguous names, unsupported repository layouts,
recursive aliases, an unborn operand that could be a worktree path, and
arguments other than the HEAD revision or the options above.

## Checking exact local commit ancestry

Use `mrml-git merge-base --is-ancestor <ancestor-id> <descendant-id>`
inside an ordinary primary or registered linked checkout. Both operands
must be full commit IDs in the repository's SHA-1 or SHA-256 format.
The command reports status 0 or 1 with no output after reading the
complete descendant history. Status 1 means the ancestor was absent
from that walk. Missing or invalid commits, a shallow repository,
unsupported storage such as alternates, grafts or replacement refs,
and exhausted limits produce an error instead.

The walk uses the existing local object decoder and a cumulative
512 MiB expansion limit, with at most 1,000,000 visited commits and
1,000,000 pending commit IDs. Local ancestry establishes a graph
relationship. Publication and signer verification require separate
evidence.

## Verifying a tree from a full local object ID

For an admitted checkout, `mrml-git show-ref --verify --quiet FULL_REF`
tests presence without printing the ID. For scripts that need the verified
ID, use `mrml-git rev-parse --verify --quiet FULL_REF` (or `-q` in place
of `--quiet`). This accepts fully qualified local branch and tag names and
prints the full ID on success, including the tag's own ID for annotated tags.
A genuinely absent ref returns status 1 with both streams empty. Unsupported
operands, layouts and unreadable or unresolved targets remain errors.

Use `mrml-git show-ref --quiet` (or `-q`) to check whether a listing
has any matching refs without printing rows. Listing filters such as
`--branches` (also `--heads`) and `--tags` still apply. A verified
match returns status 0 and an empty selection returns status 1.
For exact-name existence, `show-ref --exists FULL_REF` returns status 2
when the ref is absent.

Use `mrml-git rev-parse --verify FULL-OBJECT-ID^{tree}` in an ordinary
primary or registered linked checkout. The operand must be a full ID
in the repository's SHA-1 or SHA-256 format. A tree selects itself, a
commit selects its root tree, and an annotated tag can lead to either
through its declared target types. Peeling uses at most 128 object reads
for the tag chain. The command verifies the selected tree object without
walking its entries' objects.

On success the command writes the full tree ID followed by LF. Missing
or wrong-kind objects, incomplete tag chains, abbreviations, ref names
and longer expressions are refused before stdout. The existing
`^{commit}` behavior remains available.

## Verifying a blob or annotated tag from a full local object ID

`mrml-git rev-parse --verify FULL-OBJECT-ID^{blob}` selects a blob
directly or through annotated tags. It uses the same 128-object peel
bound and full SHA-1 or SHA-256 ID rules as `^{tree}`. Missing
targets, wrong object types, ref names, abbreviated IDs, and compound
expressions are refused before stdout.

The existing `FULL-OBJECT-ID^{tag}` query returns the exact annotated
tag object ID, including the outer ID of a nested tag, without reading its
target. A full commit, tree or blob ID is refused for that suffix.

## Verifying the existence of a full local object ID

`mrml-git rev-parse --verify FULL-OBJECT-ID^{object}` verifies the named
local commit, tree, blob or annotated tag and prints that same full ID
followed by LF. An annotated tag returns its own ID even when its target
is absent. The same ordinary primary and registered linked checkout
scope, full SHA-1 or SHA-256 ID rules and bounded object reader apply.
Missing objects, shortened or named operands and compound expressions
are refused before stdout.

## Peeling a full local object ID to a non-tag object

`mrml-git rev-parse --verify FULL-OBJECT-ID^{}` verifies the full
SHA-1 or SHA-256 ID and returns the same ID for a direct commit, tree,
or blob. Annotated tags are followed to the first non-tag object using
their declared target types and the existing 128-object peel bound.
The selector uses the ordinary primary and registered linked checkout
scope. Missing or unsupported objects, ref names, shortened IDs, and
compound expressions are refused before stdout.

## Reporting an ordered pair of Git directories

One invocation can report both `--git-common-dir` and either `--git-dir` or
`--absolute-git-dir`. Use each query once, in either order, and include at
least one `--path-format=absolute` or `--path-format=relative` immediately
before a query. A format applies to subsequent queries until the next format
option. A query before the first format uses its normal default.
`--absolute-git-dir` stays absolute without clearing the active format.
Both paths are derived from a single admitted checkout and printed in query
order only after both queries succeed.

```text
mrml-git -C CHECKOUT rev-parse --path-format=relative --git-common-dir --path-format=absolute --git-dir
```

From a nested directory of a linked checkout, the private directory keeps
its default absolute form when it precedes a relative format marker. The
common directory on the next line is relative to that nested directory.

```text
mrml-git -C LINKED_SUBDIRECTORY rev-parse --git-dir --path-format=relative --git-common-dir
```

This pair supports only the named directory queries. Other path and revision
operands, `--`, repeated directory queries, and extra format markers are
outside the pair grammar. The existing singleton forms retain their own rules.

## Reporting the Git directory of an admitted worktree

`rev-parse --git-dir` prints `.git` at the root of an ordinary
worktree. It prints the absolute private admin path from a nested
directory or a registered linked worktree. `--absolute-git-dir` reports
the absolute private admin path. `--git-common-dir` reports the directory
shared by objects and config. Its default is relative to the effective
directory in a primary checkout and absolute in a linked checkout.
`--path-format=absolute` and `--path-format=relative` select the output form explicitly
for `--git-dir` or `--git-common-dir`. Relative paths are
formatted from the effective `-C` directory to the already validated
private or shared directory on the same volume. Output uses slash
separators. The existing restrictions on direct bare and admin-directory
discovery and repository environment overrides apply.

| Read-only query | Primary checkout, including an unborn branch | Registered linked checkout | Bare store |
| --- | --- | --- | --- |
| `--git-common-dir` | `.git` at the root, relative path from a nested directory | Absolute shared Git directory | Refused |
| `--absolute-git-dir` | Absolute path to its own Git directory | Absolute private admin directory | Refused |
| `--show-prefix` | Empty at the root, slash-terminated path below it | Relative to the linked checkout root | Refused |
| `--show-toplevel` or `--path-format=absolute --show-toplevel` | Absolute checkout root | Absolute linked checkout root | Refused |
| `--path-format=relative --show-toplevel` | `./` at the root, one `../` per nested level | Same rule from the linked checkout | Refused |

Relative output uses the effective query directory. The location queries
do not require an initial commit or index. A bare store inside a checkout
is a discovery boundary for these queries.

## Querying the layout of an admitted worktree

The single-option `rev-parse --is-bare-repository` and
`rev-parse --is-inside-git-dir` forms print `false` followed by LF
from an admitted primary or registered linked worktree, including nested
directories. They use the same discovery and configuration checks as
`rev-parse --show-prefix`. A detached HEAD in an admitted checkout does
not change the bare predicate.

Within those checkouts, `rev-parse --is-bare-repository --is-inside-work-tree`
prints `false` then `true`, each followed by LF. Reversing the options
reverses the two lines. Both use the same checkout admission check.

Bare repositories and direct metadata-directory queries, including
linked worktree admin directories, remain outside the ordinary worktree
discovery scope. These locations and repository environment overrides
are refused before stdout, even where stock Git can answer `true`.

## Finding a unique exact local merge base

Use two full IDs in the repository's SHA-1 or SHA-256 format with
`mrml-git merge-base A B` from a primary or registered linked checkout.
The command verifies the complete histories of both commits. If there is
one best common ancestor, it prints its full ID followed by LF and exits
0. Disjoint histories exit 1 with empty stdout and stderr. Multiple best
common ancestors, unresolved operands and incomplete or shallow histories
exit 128 before stdout. Symbolic revisions, abbreviated IDs, grafts,
replacement refs, alternate stores and bare discovery are outside this
profile.

Each walk is bounded to 16,384 visited commits and pending IDs. The two
walks share a 32 MiB decoded commit budget, including loose objects.
Storage decoding remains bounded by the existing 64 MiB capped-count limit.

## Counting exact local history up to a limit

Use `mrml-git rev-list --count --max-count=N FULL-COMMIT-ID` from a
primary or registered linked checkout. The flags can be given in either
order. The command prints the smaller of the number of distinct reachable
commits and `N`. It accepts decimal limits from 0 through 1,000,000 and
a full commit ID in the repository's SHA-1 or SHA-256 format.

The limit caps output. The command still verifies the complete local walk,
including merge parents, within the existing 1,000,000-commit and 64 MiB
object expansion limits. A shallow or incomplete walk, alternate storage,
grafts, replacement refs, or unsupported operands are refused before
printing a count. This bounded form leaves the existing uncapped count
interface in place.

Use `mrml-git rev-list --count --first-parent FULL-COMMIT-ID` to count
only the chain reached by following the first parent of each commit.
The two flags may be swapped and an optional `--max-count=N` follows
them. The same full-ID, checkout, and local storage restrictions apply.
The first-parent chain is checked to its root even when a cap is
specified. An unreadable commit on that chain causes refusal. The
command does not require traversing secondary parent chains. The walk
is limited to 1,000,000 commits and 64 MiB of object expansion.

Use `mrml-git rev-list --first-parent --max-count=N FULL-COMMIT-ID` to
print up to 1,000 full commit IDs, one per line, in first-parent order
from the starting commit. The two flags may be swapped. The same
complete-chain validation applies before any output, including when
the limit is zero.

## Read-only checkpoint preparation

The Rust `Repository::prepare_checkpoint` API builds prospective blob and
tree IDs and uncompressed payloads in memory for supported checkouts.
On Windows, `Repository::prepare_checkpoint_at` also discovers registered linked
checkouts. It retains and revalidates the registration, reads the linked HEAD
and index, and resolves a symbolic HEAD only through an exactly spelled loose
branch in the common directory. Detached HEAD uses the exact private object ID.
Its index input is limited to 2 MiB and 1,024 entries. It bounds path depth
to 16 components, tracked worktree reads to 32 MiB per observation, and
retained planned payloads to 32 MiB and 4,096 objects. It also limits the total
of the decoded staged blobs it verifies to 32 MiB.

It compares a second observation of tracked file contents, index and HEAD
bytes, resolved HEAD, and line-ending mode before returning a dirty plan.
The sequential recheck is non-atomic and cannot detect every change reverted between
reads. The plan is data for a later independent publication decision.
The CLI's stash and restore paths do not consume this API.
