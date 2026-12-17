# Comparing read-only ref reports with stock Git

Use Git Bash on Windows or a POSIX shell on Linux. Run this audit on a
quiescent, ordinary checkout admitted by both clients. Use absolute paths
to stock Git, MRML Git, and the checkout. Save the shell block as
`ref-report-audit.sh` and pass a fresh output directory. Repeat with a
fully qualified missing ref to check the quiet exit-1 path. Run the
commands in a clean local environment with no Git overrides.

```sh
set -eu
export LC_ALL=C
test "$#" -eq 5 || {
    printf 'usage: %s STOCK_GIT MRML_GIT REPO FULL_REF NEW_OUTPUT_DIR\n' "$0" >&2
    exit 2
}
stock=$1
mrml=$2
repo=$3
ref=$4
out=$5
case "$ref" in
    refs/heads/?*|refs/tags/?*) ;;
    *) printf 'Choose a fully qualified branch or tag.\n' >&2; exit 2 ;;
esac
mkdir -- "$out"

compare() {
    label=$1
    allowed=$2
    shift 2
    stock_status=0
    mrml_status=0
    "$stock" -C "$repo" "$@" >"$out/$label.stock.stdout" 2>"$out/$label.stock.stderr" ||
        stock_status=$?
    "$mrml" -C "$repo" "$@" >"$out/$label.mrml.stdout" 2>"$out/$label.mrml.stderr" ||
        mrml_status=$?
    printf '%s stock=%s mrml=%s\n' "$label" "$stock_status" "$mrml_status"
    printf '%s\n' "$stock_status" >"$out/$label.stock.exit"
    printf '%s\n' "$mrml_status" >"$out/$label.mrml.exit"
    case " $allowed " in
        *" $stock_status "*) ;;
        *) printf '%s: unexpected stock status\n' "$label" >&2; return 1 ;;
    esac
    if [ "$stock_status" -ne "$mrml_status" ] ||
        ! cmp -s "$out/$label.stock.stdout" "$out/$label.mrml.stdout" ||
        [ -s "$out/$label.stock.stderr" ] || [ -s "$out/$label.mrml.stderr" ]; then
        printf '%s: inspect the captured streams\n' "$label" >&2
        return 1
    fi
}

compare heads '0 1' show-ref --heads
compare tags '0 1' show-ref --tags --dereference
for namespace in heads tags; do
    compare "$namespace-inventory" 0 for-each-ref '--format=%(refname) %(objectname)' "refs/$namespace/"
    expected=1
    if [ -s "$out/$namespace-inventory.stock.stdout" ]; then
        expected=0
    fi
    if [ "$(cat "$out/$namespace.stock.exit")" -ne "$expected" ]; then
        printf '%s: listing status disagrees with inventory presence\n' "$namespace" >&2
        exit 1
    fi
    if [ "$expected" -eq 1 ]; then
        test ! -s "$out/$namespace.stock.stdout"
    fi
done
compare direct-ids 0 for-each-ref '--format=%(refname) %(objectname)' refs/heads/ refs/tags/
compare direct-types 0 for-each-ref '--format=%(refname) %(objectname) %(objecttype)' refs/heads/ refs/tags/
compare quiet-exact '0 1' show-ref --verify --quiet "$ref"
test ! -s "$out/quiet-exact.stock.stdout"
```

For example, run
`sh ref-report-audit.sh "$STOCK" "$MRML" "$CHECKOUT" refs/tags/release new-audit`.
Refer to the two stdout files for each report. The typed inventory keeps
an annotated tag's direct object ID and reports its type as `tag`.
The dereferenced listing also emits the final target on a separate
`^{}` row.

To inspect one annotated tag in a primary checkout, run these commands
from its root. Use the full local tag ref:

```sh
mrml-git show-ref --verify refs/tags/annotated
mrml-git show-ref --verify --dereference refs/tags/annotated
```

The first command prints the tag object's full ID and ref name. The
second prints that same row, then the final target's full ID on the
`refs/tags/annotated^{}` row. The suffix labels output from dereferencing;
the operand in both commands is `refs/tags/annotated`.

Quiet exact verification emits no bytes and returns 0 for a
present ref or 1 for an absent ref. The namespace controls expect an
empty branch or tag listing to return 1, and the matching fixed inventory
to return 0. Both outputs must be empty in that case.

To check a registered linked checkout that both clients admit, run the
same command with its path as the checkout and a fresh output directory.
Use a fully qualified shared branch or tag as the quiet lookup operand.
An unsupported-layout error stops the audit. Preserve that diagnostic
and leave the checkout's ownership and registration unchanged.

Linked-checkout parity was observed on native Windows for SHA-1 and
SHA-256. In the non-root Debian WSL fixture on the Windows-mounted 9p
filesystem, stock Git completed the first listing and MRML refused the
linked layout. Debian's primary-checkout empty-namespace controls passed.
A Debian linked-checkout comparison needs a normally registered fixture
on a native filesystem that both clients admit.

The audit compares output within each command and keeps the documented
LF framing. It reads local refs and their objects, and writes only the
new output directory. It covers ordinary branch and tag reports within
the client's existing limits. Signature verification, ancestry and
freshness require their own checks.

## Accepting a saved ref set before a migration

Use the offline [migration ref checker](../../../tools/review/migration-ref-check.rs)
against an operator-owned, quiescent local Git directory. Compile it with
the pinned Oracle 6 r2 Rust compiler using `--edition 2024 -D warnings`.
Use a stock Git that supports `--no-lazy-fetch` and a trusted OpenSSH
`ssh-keygen` executable. Git for Windows can use its bundled
`usr/bin/ssh-keygen.exe`.

1. Review an independent baseline capture containing exactly the admitted
   branches and tags. Pin the expected full `refs/heads/main` ID and an
   OpenSSH allowed-signers file through your established approval process.
2. Save the baseline and candidate reports as UTF-8 without BOM, retaining
   LF endings. The report is the raw output of the local command
   `git --no-lazy-fetch --no-replace-objects --git-dir LOCAL_GIT_DIR show-ref --head --dereference`.
   Keep the direct annotated-tag row and its separate peeled `^{}` row.
3. Run `migration-ref-check GIT SSH_KEYGEN GIT_DIR ALLOWED_SIGNERS MAIN_ID EXPECTED_CAPTURE CANDIDATE_CAPTURE`.
   Supply absolute paths for the two executables, local Git directory, and
   allowed-signers file. The checker compares the two captures and the local
   ref report by exact name and full ID, including both tag rows. It requires
   the local symbolic `HEAD` to name `refs/heads/main` and both reported IDs
   to equal the main pin. Stock Git verifies SSH signatures on branch and
   lightweight-tag commits, direct annotated-tag objects, and their terminal
   commits. Use the SSH-signature profile only where every selected object
   required to carry a signature has one from the supplied policy.

Each capture is limited to 1 MiB and one object format. The checker accepts
only `HEAD` and ordinary ASCII branch/tag names. Use a trusted local
repository configuration and trusted executable paths. The checker reads
the local refs and object database. Git/OpenSSH may use temporary signature
files.

Saved captures record names and IDs at the time of collection. They cannot
establish the live remote's current refs, hidden refs, default branch, or
who supplied the capture. This check also leaves object-store completeness,
reachable-history signatures, authorization and migration freshness to their
separate gates. Keep the reference capture, main pin and signer approval
independent of the candidate. Use the [history audit](../../human/VERIFY_COMMITS.md)
when the gate requires every reachable commit.