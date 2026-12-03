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
- Verify the published commit by exact ID against the independently confirmed
  Ed25519 fingerprint in docs/human/VERIFY_COMMITS.md. Create a disposable
  Ed25519 commit using the intended Windows signer and check it independently.
  Reject a changed payload and an unauthorized signer.
- Against an isolated authenticated endpoint, clone, fetch and fast-forward
  push, then reject bad credentials and a stale push. Check both peers' refs
  and object integrity after disconnecting during transfer.
- Exercise actual consumers. Windows CI needs ls-files --eol with a shell
  pathspec. Linux CI needs NUL-delimited ls-files. Host checkpoint and rollback
  use stash create/store, rev-parse HEAD, and checkout with a pathspec.
  Inspect attributes and filter configuration for each candidate repository
  before including LFS in that repository's acceptance run. Observe executable
  selection in an actual disposable desktop worktree and Handoff.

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
repository. It returns a snapshot. Writable repository discovery continues to
reject linked layouts.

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
