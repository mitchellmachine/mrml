#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
release_root=https://github.com/mitchellmachine/rustc-cet/releases/download
revision_url="$release_root/oracle-6-r2"
manifest_hash=81fffa86a0a1cb59900138d561aed2909ba69e37af400e9b2d31cde9fb580823
signer=361605294+mitchellmachine@users.noreply.github.com
fingerprint=SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc
allowed_signers="$repo_root/docs/keys/mrml-ssh-allowed-signers"

fail() {
    printf 'install-oracle-6-ci: %s\n' "$*" >&2
    exit 1
}

case "${RUNNER_OS:?RUNNER_OS is required}" in
    Linux) host=x86_64-unknown-linux-gnu; archive_url=$revision_url ;;
    Windows) host=x86_64-pc-windows-gnullvm; archive_url="$release_root/oracle-6" ;;
    *) fail "unsupported host: $RUNNER_OS" ;;
esac
: "${RUNNER_TEMP:?RUNNER_TEMP is required}" "${GITHUB_ENV:?GITHUB_ENV is required}"
runner_temp=$RUNNER_TEMP
if [ "$RUNNER_OS" = Windows ]; then
    runner_temp=$(cygpath -u "$runner_temp")
fi
staging=$(mktemp -d "$runner_temp/mrml-oracle-6.XXXXXX")
prefix_name="rust-oracle-6-$host"
archive_name="$prefix_name.tar.xz"

if [ "$#" -eq 0 ]; then
    assets="$staging/assets"
    mkdir "$assets"
elif [ "$#" -eq 2 ] && [ "$1" = --from-directory ]; then
    assets=$(CDPATH= cd -- "$2" && pwd)
else
    fail 'expected no arguments or --from-directory DIR'
fi

download() {
    if [ "$#" -ne 2 ]; then
        fail 'download requires a release asset name and destination'
    fi
    curl --fail --silent --show-error --location --retry 3 \
        --proto '=https' --proto-redir '=https' "$1" -o "$2"
}

if [ "$#" -eq 0 ]; then
    download "$revision_url/SHA256SUMS" "$assets/SHA256SUMS"
    download "$revision_url/SHA256SUMS.sig" "$assets/SHA256SUMS.sig"
fi
actual_fingerprint=$(ssh-keygen -E sha256 -lf "$allowed_signers" | awk '{print $2}')
[ "$actual_fingerprint" = "$fingerprint" ] || fail 'unexpected owner signing fingerprint'
printf '%s  %s\n' "$manifest_hash" "$assets/SHA256SUMS" | sha256sum --check --status ||
    fail 'checksum manifest differs from the pinned signed release'
ssh-keygen -Y verify -f "$allowed_signers" -I "$signer" \
    -n rustc-cet-oracle-6 -s "$assets/SHA256SUMS.sig" < "$assets/SHA256SUMS"

digest=$(awk -v archive="$archive_name" '
    { sub(/\r$/, "") }
    NF == 2 && $2 == archive { count++; digest = $1 }
    END {
        if (count != 1 || length(digest) != 64 || digest !~ /^[0-9a-f]+$/) exit 1
        print digest
    }
' "$assets/SHA256SUMS") || fail "missing or ambiguous digest for $archive_name"
if [ "$#" -eq 0 ]; then
    download "$archive_url/$archive_name" "$assets/$archive_name"
fi
printf '%s  %s\n' "$digest" "$assets/$archive_name" | sha256sum --check --status ||
    fail "archive checksum mismatch for $archive_name"

if [ "$RUNNER_OS" = Windows ]; then
    windows_root=$(cygpath -u "${SYSTEMROOT:?SYSTEMROOT is required}")
    "$windows_root/System32/tar.exe" -xf "$(cygpath -w "$assets/$archive_name")" \
        -C "$(cygpath -w "$staging")"
    prefix=$(cygpath -w "$staging/$prefix_name")
else
    tar -xJf "$assets/$archive_name" -C "$staging"
    prefix="$staging/$prefix_name"
fi
[ -d "$staging/$prefix_name/bin" ] || fail 'archive did not install its expected prefix'
printf 'MRML_ORACLE6_ROOT=%s\n' "$prefix" >> "$GITHUB_ENV"
printf 'Verified Oracle 6 %s (%s)\n' "$archive_name" "$digest"
