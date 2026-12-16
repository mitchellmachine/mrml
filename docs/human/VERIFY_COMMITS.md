# Verify every MRML commit

MRML uses ECDSA P-521 SSH signatures for Git commits. The Git object ID
identifies the object; the signature authenticates its contents. The signing
key is separate from the key used to log in to GitHub over SSH.

## Current signer and rotation evidence

The [replacement public key](../keys/mrml-ssh-p521-20261216.pub) has fingerprint
`SHA256:Q5Wn8VoWyftp1epu6seC94BdV8GjQnXg2rxQaayj+h0`. The
[detached proof](../keys/mrml-ssh-p521-20261216.pub.sig) is an OpenSSH
signature over the exact public-key bytes, made by the independently
established historical Ed25519 signer. It proves continuity for the new
public key, not that earlier commits were re-signed.

The rotation keeps published commit IDs intact. For MRML, the last commit
under the historical verification policy is
`ca8f51a994c24d3d0305f83d2739bd5a88292110`. Its ancestry continues to be
checked against the verifier recorded in that commit. Every additional
commit reachable from the audited tip, including merged parents, must
verify with the replacement key. The historical Oracle verifier is unchanged.

## Verify the published history

Use a full clone of [mitchellmachine/mrml](https://github.com/mitchellmachine/mrml),
Git 2.34 or newer, and OpenSSH with SSH signature verification support.
Run the following from the repository root in Git Bash or another POSIX
shell. Fetch `origin/main` first. Confirm the boundary commit and trusted
historical Ed25519 fingerprint through an independent channel before
relying on this audit.

```sh
(
    set -eu
    boundary='ca8f51a994c24d3d0305f83d2739bd5a88292110'
    ed25519='SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc'
    expected='SHA256:Q5Wn8VoWyftp1epu6seC94BdV8GjQnXg2rxQaayj+h0'
    principal='361605294+mitchellmachine@users.noreply.github.com'
    tip="$(git rev-parse --verify 'origin/main^{commit}')"
    test "$(git rev-parse --is-shallow-repository)" = false
    git merge-base --is-ancestor "$boundary" "$tip"
    git fsck --full --strict

    proof_dir="$(mktemp -d)"
    trap 'rm -f "$proof_dir/prior" "$proof_dir/history.pub" "$proof_dir/current.pub" "$proof_dir/current.pub.sig" "$proof_dir/signers" "$proof_dir/results"; rmdir "$proof_dir"' EXIT
    git show "$boundary:docs/keys/mrml-ssh-allowed-signers" >"$proof_dir/prior"
    git show "$boundary:docs/keys/mrml-ssh-p521.pub" >"$proof_dir/history.pub"
    git show "$tip:docs/keys/mrml-ssh-p521-20261216.pub" >"$proof_dir/current.pub"
    git show "$tip:docs/keys/mrml-ssh-p521-20261216.pub.sig" >"$proof_dir/current.pub.sig"
    fingerprint() { ssh-keygen -E sha256 -lf "$1" | awk 'NR == 1 { print $2 }'; }
    test "$(wc -l <"$proof_dir/prior" | tr -d '[:space:]')" = 1
    test "$(fingerprint "$proof_dir/prior")" = "$ed25519"
    test "$(fingerprint "$proof_dir/current.pub")" = "$expected"
    ssh-keygen -Y verify -f "$proof_dir/prior" -I "$principal" \
        -n mrml-git-key-transition-v1 -s "$proof_dir/current.pub.sig" \
        <"$proof_dir/current.pub"

    audit_range() {
        range="$1"
        key="$2"
        signer="$3"
        { printf '%s ' "$principal"; cat "$key"; } >"$proof_dir/signers"
        git -c gpg.format=ssh -c log.showSignature=false \
            -c gpg.ssh.allowedSignersFile="$proof_dir/signers" \
            log --format='%H %G? %GF' "$range" >"$proof_dir/results"
        count="$(git rev-list --count "$range")"
        awk -v signer="$signer" -v count="$count" '
            $2 != "G" || $3 != signer {
                print "Missing, invalid, or unexpected signature on " $1 > "/dev/stderr"
                failed = 1
            }
            END {
                if (NR != count || failed) exit 1
                print "Verified " NR " commits."
            }
        ' "$proof_dir/results"
    }
    historical="$(fingerprint "$proof_dir/history.pub")"
    test -n "$historical"
    audit_range "$boundary" "$proof_dir/history.pub" "$historical"
    audit_range "$boundary..$tip" "$proof_dir/current.pub" "$expected"
)
```

The audit requires no private key, passphrase, or SSH agent. It checks
authenticity for the reachable commits, not whether the code is safe,
changes were authorized, or the remote history is current.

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
