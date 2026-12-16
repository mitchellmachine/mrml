# Verify every MRML commit

Every commit reachable from the rewritten `main` of
[mitchellmachine/mrml](https://github.com/mitchellmachine/mrml) uses the current
ECDSA P-521 SSH signing key. Git object IDs identify objects; SSH signatures
authenticate their contents. The signing key is separate from the key used
for GitHub SSH login.

## Current key and continuity proof

The [current signing public key](../keys/mrml-ssh-p521-20261216.pub) has
fingerprint `SHA256:Q5Wn8VoWyftp1epu6seC94BdV8GjQnXg2rxQaayj+h0`. The
[detached rotation proof](../keys/mrml-ssh-p521-20261216.pub.sig) is a
signature over that public-key file by the historical Ed25519 signer.
It authenticates the replacement public key, not the commit-ID mapping.

Re-signing changed commit IDs without changing the file trees of the
corresponding commits. The verification guide was updated separately after
the rewrite. Existing tags and other branches were not rewritten. They may
still point to the pre-rotation history. The historical public key files
also remain available for checking earlier records and Oracle toolchains.

## Audit GitHub main

Use Git 2.34 or newer, OpenSSH signature support, and a full clone. In Git
Bash or another POSIX shell, fetch `origin/main` from the official GitHub
repository and run this from the checkout. Confirm the historical Ed25519
fingerprint through a channel you already trust before using this as an
identity check.

```sh
(
    set -eu
    export GIT_NO_REPLACE_OBJECTS=1
    identity='361605294+mitchellmachine@users.noreply.github.com'
    prior_fp='SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc'
    current_fp='SHA256:Q5Wn8VoWyftp1epu6seC94BdV8GjQnXg2rxQaayj+h0'
    tip="$(git rev-parse --verify 'origin/main^{commit}')"
    test "$(git rev-parse --is-shallow-repository)" = false
    git fsck --full --strict

    tmp="$(mktemp -d)"
    trap 'rm -f "$tmp/prior" "$tmp/current.pub" "$tmp/current.pub.sig" "$tmp/signers" "$tmp/results"; rmdir "$tmp"' EXIT
    git show "$tip:docs/keys/mrml-ssh-allowed-signers" >"$tmp/prior"
    git show "$tip:docs/keys/mrml-ssh-p521-20261216.pub" >"$tmp/current.pub"
    git show "$tip:docs/keys/mrml-ssh-p521-20261216.pub.sig" >"$tmp/current.pub.sig"
    finger() { ssh-keygen -E sha256 -lf "$1" | awk 'NR == 1 { print $2 }'; }
    test "$(wc -l <"$tmp/prior" | tr -d '[:space:]')" = 1
    test "$(wc -l <"$tmp/current.pub" | tr -d '[:space:]')" = 1
    test "$(finger "$tmp/prior")" = "$prior_fp"
    test "$(finger "$tmp/current.pub")" = "$current_fp"
    ssh-keygen -Y verify -f "$tmp/prior" -I "$identity" \
        -n mrml-git-key-transition-v1 -s "$tmp/current.pub.sig" <"$tmp/current.pub"

    { printf '%s ' "$identity"; cat "$tmp/current.pub"; } >"$tmp/signers"
    git -c gpg.format=ssh -c log.showSignature=false \
        -c gpg.ssh.allowedSignersFile="$tmp/signers" \
        -c gpg.minTrustLevel=fully log --format='%H %G? %GF' "$tip" >"$tmp/results"
    count="$(git rev-list --count "$tip")"
    awk -v signer="$current_fp" -v count="$count" '
        $2 != "G" || $3 != signer {
            print "Missing, invalid, or unexpected signature on " $1 > "/dev/stderr"
            failed = 1
        }
        END {
            if (NR == 0 || NR != count || failed) exit 1
            printf "Verified %d commits.\n", NR
        }
    ' "$tmp/results"
)
```

This checks every reachable commit, including merged parents. It needs no
private key, passphrase or SSH agent. It does not establish that the code is
safe, that every change was authorized, or that the remote is current.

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
