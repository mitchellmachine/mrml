# MRML Doors

Doors is MRML's first-party Rust project for running selected Windows
applications in an isolated guest. The console and termination core and its
standalone Windows reference fixture have hosted qualification. Guest
execution remains unverified on native Gigakernel, Linux KVM, and Windows
WHPX. [Console evidence and replay commands](../../docs/WINE_CONSOLE_CHECKPOINT.md)

## Compatibility roadmap

The Windows layer targets [Proton-level](https://github.com/ValveSoftware/Proton)
compatibility for Windows games on Steam. Proton is the compatibility
benchmark, not a code dependency. Steam support and parity are not
implemented or verified today; the first guest milestone is a headless
Windows console application.

Doors will provide separate Windows and Linux ABI layers over a shared
sandbox. The Windows layer owns PE loading and Windows APIs; the
Linux layer will own ELF loading and Linux user-space syscalls. Both will
use the same launch, resource, console, and retirement interfaces. Neither
ABI falls back to its host OS. JIT compilation will be optional, off by
default, and enabled only for a guest policy that can enforce separation
between writable and executable memory.

[Windows and Linux dependency boundaries](ABI_BOUNDARY.md)

## Source layout

| Component | Source home |
| --- | --- |
| Shared Doors values | [common](common/mrml.toml) provides bounded console byte storage and value-only entry and stack ranges. |
| Linux personality values | [linux](linux/mrml.toml) owns completed process termination metadata. The Linux loader and guest runtime remain planned. |
| Portable Windows-facing core | [core](core/mrml.toml) owns named imports, guest-local console state and exit semantics. Its Rust tests and reference fixture live beside the core. |
| Offline PE inspection and import planning | [pe](pe/mrml.toml) owns the console profile and import rules. [Inspect the fixture](../../docs/WINE_PE_INSPECTION.md). |
| Windows ABI and API families | The [x64 console adapter](core/src/x64/mod.rs) translates checked callee frames into guest-local typed operations. [ABI and replay](../../docs/WINE_X64_CALL_ADAPTER.md). |
| Application results | [result](result/mrml.toml) validates console and exit records for one retired instance. [Publication prerequisites](../../docs/WINE_APPLICATION_RESULT.md). |
| Platform adapters | Put Doors-specific native Gigakernel, KVM, and WHPX adapters here when they exist. Generic VM primitives, [KVM](../system/vmm/kvm), [WHP](../system/vmm/whp), and capability services stay in their shared owners. |

All three adapters will run one common Doors guest. The host remains
responsible for platform handles, mappings and retiring projected authority.
[Architecture and admission gates](../../docs/WINE_MICROVM.md) ·
[Ingress and retirement boundary](LIFECYCLE.md) ·
[Offline fixture replay](../../docs/WINE_X64_OFFLINE_REPLAY.md)

Git tracks the Rust API-family source and tiny fixture sources. Generated
DLLs and EXEs belong under `target/`. User applications and private guest
volumes stay outside Git. The hosted test entry point is
`mrml test org.mrml.library.windows-compat --target windows --release`.
Use `--target linux` for the non-root Debian replay.

## Hosted Linux developer checks

Use the pinned MRML frontend to build the
[opt-in console workload](linux/README.md#run-the-standalone-hosted-console-workload).
For the exact saturation and separate wait fixture, see
[interleaved console sessions](linux/README.md#resume-a-console-session-across-drives).
Both operate on caller-provided bytes and modeled wait values.

## Replay the hosted endpoint regressions

The [Core](core/mrml.toml) and [Result](result/mrml.toml) `mrml test`
commands discover tests from their own library roots. Build the separate
[endpoint relay fixture](result/fixtures/hosted_endpoint_relay.rs) to
discover the two launch-ownership regressions.

From the repository root, use [Oracle 6 r2](../../docs/compiler/oracles/ORACLE-0006.md)
with `MRML_ORACLE6_ROOT` set to its verified host installation. Use the
same host and checkout for the debug provider archives and the harness.
If the matching debug archives are already available, reuse them and
start at the harness link. Stop if a build or link fails.

**Windows PowerShell**

~~~powershell
mrml build org.mrml.library.windows-compat-result --target windows
mrml build org.mrml.library.doors-linux --target windows
$deps = 'target/mrml-native/windows/debug'
$out = 'target/hosted-endpoint-relay/windows'
New-Item -ItemType Directory -Force $out | Out-Null
$pin = $env:MRML_ORACLE6_ROOT
& "$pin/bin/rustc.exe" --edition 2024 --target x86_64-pc-windows-gnullvm `
  -D warnings -C panic=abort -C opt-level=3 -C target-feature=+crt-static `
  -C "linker=$pin/llvm-mingw/bin/x86_64-w64-mingw32-clang.exe" `
  --crate-name doors_endpoint_relay --test -Zpanic-abort-tests `
  -L "dependency=$deps" --extern "mrml_doors_common=$deps/libmrml_doors_common.rlib" `
  --extern "mrml_doors_linux=$deps/libmrml_doors_linux.rlib" `
  --extern "mrml_kernel=$deps/libmrml_kernel.rlib" `
  --extern "mrml_windows_compat_result=$deps/libmrml_windows_compat_result.rlib" `
  packages/doors/result/fixtures/hosted_endpoint_relay.rs -o "$out/hosted-endpoint-relay.exe"
& "./$out/hosted-endpoint-relay.exe" --list
~~~

**Non-root Debian**

~~~bash
mrml build org.mrml.library.windows-compat-result --target linux
mrml build org.mrml.library.doors-linux --target linux
deps=target/mrml-native/linux/debug
out=target/hosted-endpoint-relay/linux
mkdir -p "$out"
"$MRML_ORACLE6_ROOT/bin/rustc" --edition 2024 --target x86_64-unknown-linux-gnu \
  -D warnings -C panic=abort -C opt-level=3 -C linker=/usr/bin/cc \
  --crate-name doors_endpoint_relay --test -Zpanic-abort-tests \
  -L "dependency=$deps" --extern "mrml_doors_common=$deps/libmrml_doors_common.rlib" \
  --extern "mrml_doors_linux=$deps/libmrml_doors_linux.rlib" \
  --extern "mrml_kernel=$deps/libmrml_kernel.rlib" \
  --extern "mrml_windows_compat_result=$deps/libmrml_windows_compat_result.rlib" \
  packages/doors/result/fixtures/hosted_endpoint_relay.rs -o "$out/hosted-endpoint-relay"
"./$out/hosted-endpoint-relay" --list
~~~

Discovery should list these two selectors. Replace `--list` with
`--test-threads=1` to run both or use `--exact` followed by one selector.

- `full_stdout_collector_keeps_its_result_when_peer_retires`
- `two_hosted_launches_keep_results_separate_when_one_view_reconnects`

The fixtures admit two modeled applications with unit backing in one
hosted admission table. A guest-backed replay requires Launcher to
deliver authenticated stdout and terminal events for the exact live
`ApplicationMicrovmEndpoint` and projection incarnation, close that
launch's ingress, and supply owner-observed retirement of its native
backing and projection. [Runner handoff](LIFECYCLE.md#backend-owner-handoffs)

## Synthetic command-line input

The portable core accepts an exact NUL-terminated UTF-16 fixture buffer of
at most 256 code units, including the terminator, and returns at most 16
arguments, including the program-name token. It checks UTF-16 pairing and
keeps the argument text as UTF-16. The parser follows the Microsoft C
startup rules for space and tab separators, the special program-name
token, and quotes and backslashes in later arguments. The fixture profile
refuses an empty program token, leading separators, and unclosed quotes.
[Microsoft C startup parsing rules](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments?view=msvc-170)

`ConsoleFixture::with_command_line` validates the caller's synthetic input
before creating a fixture and retains the parsed arguments for Rust callers.
The caller supplies any stdout grant separately. Fixtures created without
startup input still have no command-line value. The console fixture keeps
its three named imports. The separate hosted x64 model can bind and read
the accepted process command line from an exact read-only fixture view.
The default import profile retains its original three operations.
[GetCommandLineW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getcommandlinew) · [CommandLineToArgvW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-commandlinetoargvw)
