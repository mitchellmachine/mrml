# Hosted child-process result receiver

The tracked `tools/ci/hosted-result-receiver.rs` fixture runs only its own
executable with fixed harmless
`--emit` modes. Its child handle and private stdout pipe associate one bounded
capture with one local process. The published Storage `gigafs_pe_cow_result.rs`
defines the 12-byte `MRMLCOW` v1 record, but that record has no run identity.
This fixture does not authenticate a guest or prove teardown, backing release,
or installed admission.

The receiver reads at most 13 bytes. It accepts only the exact
12-byte record, EOF, and success from that child. Missing, partial, invalid,
duplicate or overlong records, and a nonzero exit refuse. A two-second deadline
kills and waits for the deliberately waiting synthetic child, then joins its
reader. The fixed child modes spawn no descendants. A later valid child still
succeeds after a refused capture. The PID is diagnostic only.

## Replay

Use the pinned Oracle 6 r2 compiler. On Windows, from the repository root:

```powershell
$oracleBin = Join-Path $env:LOCALAPPDATA 'MRML\Toolchains\Oracle6-r2\rust-oracle-6-x86_64-pc-windows-gnullvm\bin'
$env:PATH = "$oracleBin;$env:PATH"
New-Item -ItemType Directory -Force 'target/launcher-hosted-result-child' | Out-Null
& (Join-Path $oracleBin 'rustc.exe') --edition 2024 -D warnings tools/ci/hosted-result-receiver.rs -o target/launcher-hosted-result-child/hosted_result_receiver.exe
& target/launcher-hosted-result-child/hosted_result_receiver.exe
```

On non-root Debian, set `MRML_ORACLE6_ROOT` to the pinned installation:

```sh
mkdir -p target/launcher-hosted-result-child
"$MRML_ORACLE6_ROOT/bin/rustc" --edition 2024 -D warnings tools/ci/hosted-result-receiver.rs -o target/launcher-hosted-result-child/hosted_result_receiver_linux
target/launcher-hosted-result-child/hosted_result_receiver_linux
```

Both hosts passed with exit 0 and exactly:

```text
hosted_result=complete later_missing=refused duplicate=refused nonzero_exit=refused wait=timed_out teardown=not_checked guest_identity=unverified
```

Oracle rustc commit on both hosts: `725c06fe9f32c87125361fadd06faa19be82ee0a`.
The tracked source is byte-identical to the compiled target-only source above.
SHA-256: source `7C654FF2B86A19BA73A95C9D83A0CB8DB00B40653F273870454323D25BD6C49D`;
Windows executable `98098A5B4A5DF3D0C7195F8EB14190DBB0E2C8AF356A35B0A79863B134FBC268`;
Debian executable `9D0F8CBA0BAADE1D1603EC3E6A5BB21143E61F1508A862AFEADEBEC6A1408DE9`;
Windows run log `7BDC0FFDBECF463B2D4F452669EFFD9FCECE830FCC9AD29D3543D7F3FACF40B9`.
The Debian exit and output were observed directly; no separate raw Debian log was retained.

Next integration requires the actual MRML runner to retain the admitted guest
output endpoint and completion for the same launch and authenticate that source.
The record alone cannot supply that association. Owner-observed route closure,
teardown, and backing release remain separate evidence. No runtime implementation,
signer, key, trust, VM, or guest changed here.
