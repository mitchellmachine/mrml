#!/bin/sh
set -eu

if [ "$(id -u)" -eq 0 ]; then
    echo "run this hosted compiler profile as a non-root user" >&2
    exit 2
fi

reuse_driver=false
expected_driver_sha256=
case "$#" in
    0) ;;
    2)
        if [ "$1" != "--reuse-driver" ] || [ -z "$2" ]; then
            echo "usage: $0 [--reuse-driver EXPECTED_SHA256]" >&2
            exit 2
        fi
        reuse_driver=true
        expected_driver_sha256=$2
        ;;
    *)
        echo "usage: $0 [--reuse-driver EXPECTED_SHA256]" >&2
        exit 2
        ;;
esac

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
frontend="$root/target/linux-bootstrap/debug/mrml"
source_file="$root/docs/compiler/probes/frontend_compile_pe.rs"
run="$root/target/compiler-profile-elf/run-$$"
object="$run/frontend_compile_elf.o"
executable="$run/frontend_compile_elf"
inspection="$run/inspection.json"
inspection_error="$run/inspection.stderr"
receipt="$run/receipt.txt"

if [ ! -f "$frontend" ]; then
    echo "build target/linux-bootstrap/debug/mrml with the pinned Oracle before running this probe" >&2
    exit 2
fi
if [ -e "$run" ]; then
    echo "refusing to reuse artifact-profile output $run" >&2
    exit 2
fi
mkdir -p "$run"

if [ "$reuse_driver" = false ]; then
    "$frontend" build mrml-rustc-driver --release
fi
driver="$root/target/mrml-native/linux/release/mrml-rustc"
if [ ! -f "$driver" ]; then
    echo "declared compiler-driver output is missing" >&2
    exit 1
fi
driver_sha256=$(sha256sum "$driver" | cut -d ' ' -f1)
if [ "$reuse_driver" = true ] && [ "$driver_sha256" != "$expected_driver_sha256" ]; then
    echo "declared compiler-driver identity does not match --reuse-driver" >&2
    exit 1
fi

"$driver" --inspect-source-json "$source_file" --target-os linux --features \
    > "$inspection" 2> "$inspection_error"
if [ -s "$inspection_error" ]; then
    echo "successful source inspection wrote to standard error" >&2
    exit 1
fi
grep -F '"active_items":1' "$inspection" > /dev/null
grep -F '"status":"ok"' "$inspection" > /dev/null
grep -F "\"path\":\"$source_file\"" "$inspection" > /dev/null

"$driver" --emit elf64 --function start "$source_file" -o "$object" --target-os linux
"$driver" --link-elf "$object" --entry start -o "$executable"
chmod 700 "$executable"
set +e
"$executable"
execution_status=$?
set -e
if [ "$execution_status" -ne 42 ]; then
    echo "experimental ELF output returned $execution_status instead of 42" >&2
    exit 1
fi

source_sha256=$(sha256sum "$source_file" | cut -d ' ' -f1)
object_sha256=$(sha256sum "$object" | cut -d ' ' -f1)
executable_sha256=$(sha256sum "$executable" | cut -d ' ' -f1)
object_bytes=$(wc -c < "$object")
executable_bytes=$(wc -c < "$executable")
cat > "$receipt" <<EOF
profile=mrml-rustc-experimental
target=linux
inspection=PASS
emit=PASS
link=PASS
run_exit=$execution_status
source_sha256=$source_sha256
driver_sha256=$driver_sha256
object_bytes=$object_bytes
object_sha256=$object_sha256
executable_bytes=$executable_bytes
executable_sha256=$executable_sha256
EOF
cat "$receipt"
