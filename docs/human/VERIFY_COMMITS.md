# Verify every MRML commit

The published `main` branch of [mitchellmachine/mrml](https://github.com/mitchellmachine/mrml)
uses SHA-1 Git object IDs and ECDSA P-521 SSH commit signatures. These are separate
properties: SHA-1 identifies the Git objects; the SSH key authenticates the
signed commit payload.

The previous **Ed25519 commit-signing** fingerprint is:

```text
SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc
```

This is not the SSH key used to authenticate pushes to GitHub. Confirm the
fingerprint through an independent channel you trust before relying on it. A key
checked into the same repository is convenient, but is not independent proof of
who controls it.

## Key transition proof

MRML moved Git signing from the previous Ed25519 key to
ECDSA P-521. The [new public key](../keys/mrml-ssh-p521.pub) has fingerprint
`SHA256:2spVCTXylVhOadhpWJegVGw3JI3m+kA1dF2BLi0XU8g`. The
[detached transition proof](../keys/mrml-ssh-p521.pub.sig) is an OpenSSH
signature from the previous Ed25519 key over the exact bytes of that public
key. It authenticates the replacement key, not the rewritten history.

From the repository root in Git Bash or another POSIX shell, verify the
transition with the independently trusted Ed25519 fingerprint above:

```sh
(
    set -eu
    prior=docs/keys/mrml-ssh-allowed-signers
    next=docs/keys/mrml-ssh-p521.pub
    test "$(wc -l <"$prior" | tr -d '[:space:]')" = 1
    test "$(ssh-keygen -E sha256 -lf "$prior" | awk '{print $2}')" = \
        'SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc'
    ssh-keygen -Y verify -f "$prior" \
        -I '361605294+mitchellmachine@users.noreply.github.com' \
        -n mrml-git-key-transition-v1 -s "$next.sig" <"$next"
    test "$(ssh-keygen -E sha256 -lf "$next" | awk '{print $2}')" = \
        'SHA256:2spVCTXylVhOadhpWJegVGw3JI3m+kA1dF2BLi0XU8g'
)
```

The transition proof was published before the P-521 re-signing. MRML
re-signed the published main history to strengthen repository signing
trust; this changed commit IDs. The audit below verifies the new history.
MRML plans to re-sign it again when MRML Git can sign and
verify it end to end with ML-DSA-87. P-521 is not post-quantum.

## Verify the published history

Use Git 2.34 or newer and OpenSSH with SSH signature verification support. Run
these commands in a POSIX shell, such as Git Bash on Windows. Start with a full
clone so the audit covers the complete parent history:

```sh
git clone --single-branch --branch main https://github.com/mitchellmachine/mrml.git
cd mrml
```

Run the following from that checkout. It checks the latest fetched GitHub
`main` and every commit reachable from it, including merged history. It does not
check unrelated local branches, tags, or unpublished references.

```sh
(
    set -eu
    previous='SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc'
    expected='SHA256:2spVCTXylVhOadhpWJegVGw3JI3m+kA1dF2BLi0XU8g'
    proof_dir="$(mktemp -d)"
    signers="$proof_dir/signers"
    results="$proof_dir/results"
    trap 'rm -f "$proof_dir/prior" "$proof_dir/next.pub" "$proof_dir/next.pub.sig" "$signers" "$results"; rmdir "$proof_dir"' EXIT

    git fetch origin refs/heads/main
    tip="$(git rev-parse --verify 'FETCH_HEAD^{commit}')"
    test "$(git rev-parse --is-shallow-repository)" = false
    git fsck --full --strict

    prior="$proof_dir/prior"
    next="$proof_dir/next.pub"
    git show "$tip:docs/keys/mrml-ssh-allowed-signers" >"$prior"
    git show "$tip:docs/keys/mrml-ssh-p521.pub" >"$next"
    git show "$tip:docs/keys/mrml-ssh-p521.pub.sig" >"$next.sig"
    test "$(wc -l <"$prior" | tr -d '[:space:]')" = 1
    test "$(wc -l <"$next" | tr -d '[:space:]')" = 1
    test "$(ssh-keygen -E sha256 -lf "$prior" | awk '{print $2}')" = "$previous"
    ssh-keygen -Y verify -f "$prior" \
        -I '361605294+mitchellmachine@users.noreply.github.com' \
        -n mrml-git-key-transition-v1 -s "$next.sig" <"$next"
    test "$(ssh-keygen -E sha256 -lf "$next" | awk '{print $2}')" = "$expected"
    printf '%s ' '361605294+mitchellmachine@users.noreply.github.com' >"$signers"
    cat "$next" >>"$signers"

    git -c gpg.format=ssh -c log.showSignature=false \
        -c gpg.ssh.allowedSignersFile="$signers" \
        log --format='%H %G? %GF' "$tip" >"$results"

    count="$(git rev-list --count "$tip")"
    awk -v expected="$expected" -v count="$count" '
        $2 != "G" || $3 != expected {
            print "Missing, invalid, or unexpected signature on " $1 > "/dev/stderr"
            failed = 1
        }
        END {
            if (NR == 0 || NR != count || failed) exit 1
            print "Verified all " NR " commits."
        }
    ' "$results"
)
```

The audit is read-only with respect to commits. It needs no private key,
passphrase, SSH agent, or GnuPG keyring. Success means each audited commit has
a valid signature from the pinned key. It does not establish that the code is
safe, that every change was authorized, or that GitHub exposed all history.

## Mirror verification and freshness

The SSH audit above checks authenticity of reachable GitHub commits. A valid history can still be stale. The separate [MRML mirror and cadence verifier](../gitd/client/WINDOWS_READINESS.md#checking-the-daily-publication-window) has two-mirror fixture coverage, including a signed 24-hour publication expectation and bounded exceptions. Freshness is unknown without an independently maintained anchor and trusted time. A missed window describes repository evidence only, never the author's safety or availability. The feature does not establish a live production cadence or a complete Windows Git replacement.

## Object formats and migration

Public MRML history remains SHA-1. The GitHub-compatible SSH commit signature,
experimental detached post-quantum proof, and Git object format are separate.
An offline SHA-256 migration must produce a distinct repository and verify the
mapping from original objects to new objects. Original signatures cover the
original bytes and cannot authenticate rewritten commit objects. Do not treat
fixture conversion, GitHub's signature badge, or matching bare refs as proof of
a complete production migration or both signatures.

## Older history and MRML's in-tree verifier

An earlier GitHub migration rewrote and re-signed the published history, changing
commit IDs. Older checkouts may contain different commit IDs and OpenPGP
signatures. The checked-in OpenPGP key and MRML's in-tree OpenPGP verifier are
separate from this SSH audit; they do not verify the new GitHub history.
