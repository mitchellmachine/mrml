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

### Repeated authenticated dual publication

Build the Windows Git release package, then run the following from the checkout root.

```powershell
node packages/tools/git/tests/windows/https-negotiation.cjs --dual
```

The fixture creates an ephemeral HTTPS bearer, a loopback TLS endpoint, disposable SHA-1 and SHA-256 bare repositories and an independently enrolled fixture signing identity. The native client runs with only Windows System32 on its process PATH. Stock Git serves receive-pack and upload-pack as the independent endpoint, reads the resulting refs, runs fsck and verifies the Ed25519 commit signature. Node crypto separately verifies the ML-DSA-65 signature over the binding reconstructed from the received commit bytes. The test requires Node with ML-DSA context support.

With the experimental SSH gate enabled and the repository's HTTP credential provider set to standard-input, `publish-dual` takes the remote name, short branch name, exact signed commit, expected old branch and notes IDs, and trusted SSH and ML-DSA public key files. Use all-zero IDs for absent refs. It sends one atomic receive-pack transaction for a single child commit and its corresponding new flat proof note. Both old IDs must match. A rejected note, stale lease or missing atomic capability must leave both remote refs intact. When the response is incomplete, the client reads both remote refs from one authenticated receive-pack advertisement. The proposed pair confirms publication. The expected old pair reports unchanged. Any other pair or failed readback reports an unknown outcome. The client makes no automatic second write. For an unknown outcome, restore read access and verify both refs before issuing any new publication.

`fetch-dual` takes the remote name, short branch name and the two trusted public key files. It imports the advertised pair into the object database and prints both verified IDs. Local branch and worktree activation remain separate operations. This fixture covers a headless broker identity, authenticated loopback endpoints, initial and follow-up publication, connection loss before and after application, denied readback, and preservation of both proof notes. Production signers, arbitrary server capability profiles, multi-commit updates and working-tree cutover require separate evidence.
