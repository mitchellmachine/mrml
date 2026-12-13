# Doors x64 offline fixture replay

This replay combines the [portable x64 adapter](WINE_X64_CALL_ADAPTER.md)
with the PE inspection source at `2109241605fe3add85ec7ca9a1f1d004749a8328`
and the result collector source at `abbb82126d329821ab1d902319465fcf14d35d5e`.
The integration uses `ConsolePePlan::bindings`, `PeFileInspection`,
and `ApplicationResultCollector::validate_after_teardown`. The result
library re-exports the adapter's value-only event type from the core.

Use pinned Oracle 6 and build `org.mrml.library.windows-compat-pe` and
`org.mrml.library.windows-compat-result` with `mrml build`, `--release`,
and `--target windows` or `--target linux`. Substitute the corresponding
`target/mrml-native/<platform>/release` directory for `ARTIFACTS`. Pass
the preserved original PE from the [Windows fixture recipe](WINE_CONSOLE_CHECKPOINT.md#replay-and-evidence).
The checker validates the PE digest and reads the payload through the
checked layout. It uses a copied callee stack and synthetic retirement.

The replay supplies two fixed, bounded UTF-16 command lines. Their quoted
arguments select the ordinary exit code `0x00000025` or the wide exit code
`0x01020325` inside the harness. Both include a synthetic `--stdout` request.
Without a separate output grant the x64 adapter returns a null handle with
`ConsoleNotGranted`. With an explicit grant the replay checks all 25 output
bytes and the reported write count, then prints the validated bytes as hex
alongside the exit code.

~~~text
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_windows_compat=ARTIFACTS/libmrml_windows_compat.rlib --extern mrml_windows_compat_pe=ARTIFACTS/libmrml_windows_compat_pe.rlib --extern mrml_windows_compat_result=ARTIFACTS/libmrml_windows_compat_result.rlib --extern mrml_kernel=ARTIFACTS/libmrml_kernel.rlib --extern mrml_crypto=ARTIFACTS/libmrml_crypto__core.rlib packages/doors/core/fixtures/replay_x64_calls.rs -o REPLAY
REPLAY console.exe
~~~

The synthetic check exercises the documented ABI subset. Runtime
publication requires authentic guest and matching projection retirement.
