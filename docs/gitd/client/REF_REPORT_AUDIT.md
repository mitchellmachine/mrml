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
`^{}` row. Quiet exact verification emits no bytes and returns 0 for a
present ref or 1 for an absent ref. Empty branch or tag listings may
return 1. The fixed inventory succeeds with empty output on an empty
selection.

The audit compares output within each command and keeps the documented
LF framing. It reads local refs and their objects, and writes only the
new output directory. It covers ordinary branch and tag reports within
the client's existing limits. Signature verification, ancestry and
freshness require their own checks.
