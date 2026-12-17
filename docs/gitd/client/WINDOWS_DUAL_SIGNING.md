# Windows dual commit signing

## Commit and proof format

The ordinary Git commit carries an Ed25519 SSH signature in its normal Git
signature header. MRML's detached ML-DSA-65 proof authenticates the final commit
contents, including that SSH signature. GitHub documents verification of the
SSH signature. MRML independently verifies the detached proof.
[GitHub commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)

The legacy version 1 note uses pure FIPS 204 ML-DSA-65 with the ASCII context
`mrml.git.ssh-signed-commit.v1`. The signed message is the 32-byte SHA-256
digest of the concatenation of that context, one zero byte, the unsigned
64-bit big-endian byte length and the exact signed commit object contents.
Git's loose-object header and compression are outside those contents.

The note blob contains the ASCII line `MRML-GIT-ML-DSA-65-V1`, one LF, and
the 3309-byte ML-DSA-65 signature. The notes ref is
`refs/notes/mrml-ml-dsa-65-v1`. The annotated object ID selects the note.
The cryptographic binding covers the signed bytes even in a SHA-1 repository.
Stock Git can transport this ref with an explicit matching fetch refspec.
A clone's ordinary branch fetch can omit notes. A protected publisher must
publish the commit and corresponding notes update together and reject stale
or conflicting ref updates.

Use `mrml-git -C REPO verify-dual REV TRUSTED_SSH_SIGNERS TRUSTED_PQ_KEY`
with the experimental SSH switch. Select the two public-key files through an
independently trusted channel. The second file holds exactly 1952 raw bytes
of an ML-DSA-65 public key. Run `mrml-git verify-dual --help` to check the
local CLI profile. The legacy note has no ML-DSA-87 form.
A successful result requires both signatures. Failure to obtain or verify
the note is an error. Local verification does not establish GitHub badge state.

On a registered Windows or Linux linked worktree, local `verify-dual`,
`verify-commit`, and the verification guide’s SSH log projection resolve
`HEAD` from that checkout and read shared Git objects and refs. Use
independently trusted key files. The configured relative allowed-signers
path for `verify-commit` is resolved from the selected worktree root.
`verify-dual --all` requires complete history. Public mirror verification
still requires an authorized fresh Tor stream for each connection.


## Runnable Windows fixture broker

Build the Git package for Windows and run
`mrml-git-session-agent fixture-session NEW-DIRECTORY APPROVED-CLIENT --notify`.
The owner controls the foreground process through standard input. It starts
locked and requires an unused directory. `add` generates a disposable key
pair in locked pages. `grant N` launches the pinned executable with argument
`agent-request` and the fresh checkout as its working directory. The limit
is 1 through 16 signatures, with a 60-second deadline. The executable and
its ancestor directories remain open against replacement. The broker checks
the child's user SID, logon authentication LUID and terminal session. Only
that child receives the new request and reply pipes. The owner must trust
the selected executable and its dependencies with the granted operations.

An automation child writes one UTF-8 line `commit MESSAGE` to its standard
output and reads its response on standard input. The broker constructs the
commit from its selected repository index, HEAD, fixed fixture identity and
main branch. A successful response contains `SIGNED COMMIT PROOF KEYPAIR`.
COMMIT and PROOF are Git object IDs. Public keys remain in
`.git/KEYPAIR/allowed-signers` and `.git/KEYPAIR/ml-dsa.pub`.
The broker records each verified proof in a flat Git notes tree, commits that
tree with the previous notes tip as parent, and updates the local notes ref
under its Git lock. A stale tip or an existing lock rejects the update. The
fixture supports up to 4096 proofs in one fresh repository. Packed fixture
refs require a separate writer. The signed commit remains detached for the
publisher to send together with the notes tip in one remote transaction.

The owner can also approve an independently launched client with
`attach PID N`. Start that process after the broker pins the approved image.
The client hosts the local duplex pipe `\\.\pipe\mrml-git-fixture-PID` with
first-instance and reject-remote flags. The broker connects with anonymous
impersonation level and checks the kernel-reported server PID, creation time,
executable path, user SID, authentication LUID, and terminal session.
The owner must identify the specific trusted process and its dependencies.
Each accepted grant consumes a bounded number of commit operations.

Both attachment and launch return after admission. The owner can issue
`revoke` while the client remains connected. An acknowledgement invalidates
every older grant and waits for an in-progress signing transaction to finish.
`lock` and `remove` also release the loaded keys. Reopening the same identity
requires a fresh grant. `list` reports loaded or empty.

For an established disposable identity, the trusted owner passes
`enroll-fixture` followed by LF and exactly 32 cryptographically random
factor bytes over the broker's private redirected standard input. Keep that
factor with the owner. The broker returns the public pair identifier.
Current-user DPAPI protects both independent seeds with the factor as
additional entropy. A fixture-prefixed generic Windows credential holds
the ciphertext with logon-session persistence. The broker starts locked.
A new broker in the same logon can use `unlock-fixture ID` followed by LF
and the same 32-byte factor. `forget-fixture ID` locks the broker and
deletes that encrypted enrollment. These commands are owner-only. Factor
input through a terminal is rejected. A human-facing secure prompt and
enrollment spanning Windows logons remain open. This software provider
requires trust in the owner and broker process.

Each primitive use and owner revocation records a fixed, flushed audit event
in `.git/agent-audit`. The explicit `--headless-fixture` mode records disabled
notifications. With `--notify`, failed Windows submission denies signing.
Actual rendering, suppression, and real interactive sign-out need a disposable
interactive desktop. Transactional branch and proof publication also remains open.

Run `packages/tools/git/tests/windows/signing-session.ps1` from the repository
root after a native Windows release build. It exercises two broker processes,
a new Windows network-only logon using fictitious local fixture credentials,
a different executable, factor mismatch, revocation, lock, explicit deletion,
and independent verification. The alternate logon runs a local pipe test
without contacting a remote or ending the desktop session.

The fixture invokes stock Git by absolute path for read-only checks.
`verify-commit` independently checks Ed25519. `notes list` resolves each
annotated commit in the current native notes tree and must return the exact proof
blob from the broker receipt. MRML then runs `verify-dual` against that
commit. Atomic publication to a remote and a fresh receiver fetch remain
separate transport acceptance tests.

For a local proof inventory, run
`mrml-git -C REPO notes --ref=mrml-ml-dsa-65-v1 list FULL_COMMIT_ID` in a
primary checkout. The full ref spelling `refs/notes/mrml-ml-dsa-65-v1` also
works. The command prints the proof blob ID and checks that the selected commit
and blob exist. To authenticate both signatures, use `verify-dual` with
independently trusted keys.


## Production acceptance checks

- Start an ordinary interactive process in the user's logon session with an
  empty key table. The owner manually adds or unlocks a signing pair through
  a trusted local UI. Keep unlocked secrets in locked, non-inheritable memory,
  wipe them on remove, lock, shutdown and session termination, and never save
  a reload token. List returns public identity and grant metadata only.
- Expose a local-only named pipe with a protected logon-SID DACL and first
  instance protection. Authenticate both endpoints. For each established
  connection check token user SID, authentication LUID and terminal session
  against the broker. Bind the authenticated peer to the request and a
  live, owner-approved caller process. Same-user membership alone cannot
  grant signing rights. Reject remote clients and failed impersonation.
  [Windows named-pipe client impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)
- Grant a specific caller the ability to sign Git commits for one retained
  repository identity, one key pair, branch scope, expiry and bounded uses.
  A broker-issued nonce binds each request to its session and grant.
  Limit message sizes and serialize grant consumption with signing.
  Repository config cannot create or extend a grant.
- The broker validates canonical unsigned commit contents, tree, parents and
  selected ref. It constructs the Git SSHSIG transcript itself, reassembles
  the signed commit, then signs the versioned binding above. Return public
  results for that transaction only. Keep network authentication and its
  keys in a distinct provider. Reject arbitrary byte signing and key export.
- Record one privacy-safe audit event for each primitive key use, including
  algorithm, opaque grant ID, operation and result. Submit an accessible
  native notification for each use. Record submitted, suppressed, failed
  and observed display separately. API acceptance alone proves submission.
  Exclude paths, commit messages, credentials and secret key material.
- Test repeated use within a grant, expiry, lock, remove, replay, caller
  substitution, repository mismatch, and denial from another session.
  Use a disposable interactive session for actual sign-out and a fresh
  logon. Observe notification delivery independently in that session,
  including suppressed delivery. Process termination alone tests restart.
