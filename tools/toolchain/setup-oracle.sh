#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
toolchain_file="$repo_root/rust-toolchain.toml"
rustup_version=1.28.2
rustup_x86_64_linux_sha256=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c

die() {
    printf 'setup-oracle: %s\n' "$*" >&2
    return 1 2>/dev/null || exit 1
}


# Oracle 5 is installed and signature-checked separately; do not bootstrap
# rustup on a standalone host. Hosted CI's upstream fallback remains Oracle 4.
if [ -n "${MRML_ORACLE5_ROOT:-}" ]; then
    case "$MRML_ORACLE5_ROOT" in /*) ;; *) die "Oracle 5 prefix must be absolute" ;; esac
    oracle_rustc="$MRML_ORACLE5_ROOT/bin/rustc"
    [ -x "$oracle_rustc" ] && [ -x "$MRML_ORACLE5_ROOT/bin/cargo" ] ||
        die "Oracle 5 rustc and cargo must be installed in the selected prefix"
    oracle_identity=$("$oracle_rustc" -Vv) || die "could not identify Oracle 5"
    printf '%s\n' "$oracle_identity" | grep -Fxq 'commit-hash: df75c16c97e310baa8accd9e056daa44cc2450c2' ||
        die "wrong Oracle 5 source commit"
    printf '%s\n' "$oracle_identity" | grep -Fxq 'host: x86_64-unknown-linux-gnu' ||
        die "wrong Oracle 5 host"
    export PATH="$MRML_ORACLE5_ROOT/bin:$PATH"
    if [ -n "${GITHUB_PATH:-}" ]; then
        printf '%s\n' "$MRML_ORACLE5_ROOT/bin" >>"$GITHUB_PATH"
    fi
    if [ -n "${GITHUB_ENV:-}" ]; then
        printf 'MRML_ORACLE5_ROOT=%s\n' "$MRML_ORACLE5_ROOT" >>"$GITHUB_ENV"
    fi
    printf 'MRML standalone Oracle 5 ready\n'
    return 0 2>/dev/null || exit 0
fi

export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustup >/dev/null 2>&1; then
    [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] ||
        die "automatic rustup bootstrap supports only x86_64 Linux; install rustup first"
    command -v curl >/dev/null 2>&1 || die "curl is required to bootstrap rustup"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required to verify rustup"
    installer_dir=$(mktemp -d)
    trap 'rm -rf -- "$installer_dir"' EXIT
    installer="$installer_dir/rustup-init"
    curl --fail --location --proto '=https' --tlsv1.2 \
        "https://static.rust-lang.org/rustup/archive/$rustup_version/x86_64-unknown-linux-gnu/rustup-init" \
        -o "$installer"
    printf '%s  %s\n' "$rustup_x86_64_linux_sha256" "$installer" | sha256sum --check --status ||
        die "rustup-init checksum verification failed"
    chmod +x "$installer"
    "$installer" -y --no-modify-path --profile minimal --default-toolchain none
fi

channel=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$toolchain_file")
[ -n "$channel" ] || die "could not read one pinned channel from rust-toolchain.toml"
[ "$(printf '%s\n' "$channel" | wc -l)" -eq 1 ] || die "rust-toolchain.toml has multiple channels"

read_toml_array() {
    key=$1
    sed -n "s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*\[\(.*\)\][[:space:]]*$/\1/p" "$toolchain_file" |
        tr ',' '\n' |
        sed 's/^[[:space:]]*"//; s/"[[:space:]]*$//; /^[[:space:]]*$/d'
}

if ! rustup toolchain list | sed 's/ (default)//; s/ (active)//' | grep -Eq "^${channel}(-|$)"; then
    rustup toolchain install "$channel" --profile minimal
fi

installed_components=$(rustup component list --toolchain "$channel" --installed)
while IFS= read -r component; do
    if ! printf '%s\n' "$installed_components" | grep -Eq "^${component}(-|$)"; then
        rustup component add --toolchain "$channel" "$component"
    fi
done < <(read_toml_array components)

installed_targets=$(rustup target list --toolchain "$channel" --installed)
while IFS= read -r target; do
    if ! printf '%s\n' "$installed_targets" | grep -Fxq "$target"; then
        rustup target add --toolchain "$channel" "$target"
    fi
done < <(read_toml_array targets)

oracle_file="$repo_root/docs/compiler/oracles/ORACLE-0004.md"
[ -f "$oracle_file" ] || die "no oracle record found"
expected_commit=$(sed -n -E 's/^- full commit: `([0-9a-f]{40})`[[:space:]]*$/\1/p' "$oracle_file")
[ -n "$expected_commit" ] || die "could not read the full commit from $oracle_file"
actual_commit=$(rustup run "$channel" rustc -Vv | sed -n 's/^commit-hash: //p')
[ "$actual_commit" = "$expected_commit" ] || die "rustc commit $actual_commit does not match $oracle_file ($expected_commit)"

export RUSTUP_TOOLCHAIN="$channel"

# GitHub-compatible Actions runners, including Gitea's act_runner, expose these
# files to persist environment changes into subsequent workflow steps.
if [ -n "${GITHUB_PATH:-}" ]; then
    printf '%s\n' "$HOME/.cargo/bin" >>"$GITHUB_PATH"
fi
if [ -n "${GITHUB_ENV:-}" ]; then
    printf 'RUSTUP_TOOLCHAIN=%s\n' "$channel" >>"$GITHUB_ENV"
fi

printf 'MRML oracle ready: %s (%s)\n' "$channel" "$actual_commit"
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    printf 'Run `source tools/toolchain/setup-oracle.sh` to retain RUSTUP_TOOLCHAIN in this shell.\n'
fi
