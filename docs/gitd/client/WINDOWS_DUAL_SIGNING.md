# Windows dual commit signing

## Commit and proof format

The ordinary Git commit carries an Ed25519 SSH signature in its normal Git
signature header. MRML's detached ML-DSA-65 proof authenticates the final commit
contents, including that SSH signature. GitHub documents verification of the
SSH signature. MRML independently verifies the detached proof.
[GitHub commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)

Version 1 uses pure FIPS 204 ML-DSA-65 with the ASCII context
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
independently trusted channel. The second file holds exactly 1952 raw bytes.
A successful result requires both signatures. Failure to obtain or verify
the note is an error. Local verification does not establish GitHub badge state.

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
The two objects are available for independent verification and subsequent
ref publication. The broker leaves branch and notes refs to the publisher.

`list` reports loaded or empty. `lock` and `remove` wipe the fixture keys.
Owner commands are processed between grants. `quit` destroys the process.
Each primitive use records a fixed audit event in `.git/agent-audit`.
The explicit `--headless-fixture` mode records that notifications were
disabled. With `--notify`, Windows submission failures deny the operation.
A successful submission does not prove a notification reached the screen.

This executable covers ephemeral fixture identities and broker-launched
automation. Import of existing protected identities, attachment by separately
started processes, immediate revocation during an active grant, transactional
publication, real sign-out and independently observed notification delivery
remain production acceptance items.

## Proposed Windows agent

The full Windows agent needs a protected provider for existing identities. The current Windows client
implements verification. The following agent lifecycle and IPC contract are
design requirements awaiting implementation and native testing.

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
