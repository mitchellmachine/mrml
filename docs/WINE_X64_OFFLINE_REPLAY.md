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

The launch description checks the original fixture's file-backed RX entry
byte and the declared intent of its page at the proposed image base. The
fixture uses a 64 KiB aligned image base and proposed guest addresses
below `0x8000_0000_0000`. The entry must equal the image base plus the
checked entry RVA. The stack window must be disjoint from the whole image
extent. The proposed RSP must start the existing aligned 40-byte prefix,
whose return and home slots contain zero placeholders in this replay.
These bounded bytes carry no Windows command-line text or exit status.

The original PE replay reports entry `0x140001000`, initial RSP
`0x70000058`, and a 40-byte initial prefix. The later import calls use the
existing synthetic callee frames. The fixture remains data throughout.

The replay passes the checked ranges to the ABI-neutral Doors launch plan
with the exact application specification, RX entry intent, RW stack
intent, and a bounded stdout budget. The budget limits result staging.
The fixture still gets its stdout grant separately. After the synthetic
factory returns, the plan compares the complete supplied endpoint with
the supervisor's live retained route and application specification.
This check does not create the association between a real prepared guest
and its endpoint.

The replay supplies two fixed, bounded UTF-16 command lines. Their quoted
arguments select the ordinary exit code `0x00000025` or the wide exit code
`0x01020325` inside the harness. Both include a synthetic `--stdout` request.
Without a separate output grant the x64 adapter returns a null handle with
`ConsoleNotGranted`. With an explicit grant the replay checks all 25 output
bytes and the reported write count, then prints the validated bytes as hex
alongside the exit code. It also checks that the result belongs to the
same endpoint supplied to the launch plan's route check.

The default replay also splits the same PE-backed payload across two
synchronous WriteFile calls on one synthetic stdout handle. It checks
the 8-byte first fragment and the 17-byte second fragment separately,
including both DWORD counts and the surrounding stack bytes. The
collector receives stdout at sequences 0 and 1, then the full
0x01020325 exit value at sequence 2. The result contains the original
25 bytes in order within the original 25-byte budget.

The default replay also checks the stdout-only grant after staging the
ordinary 25-byte write. The synthetic GetStdHandle call with the
standard error selector returns INVALID_HANDLE_VALUE. A WriteFile call
using that value returns FALSE and preserves its sentinel count slot.
Both refusals leave the accepted stdout intact. The collector still
receives stdout at sequence 0 and the full 0x01020325 exit at sequence 1.
The current model has a stdout grant and event type only.

The budget control keeps the original 25-byte write and stdout grant but
supplies a 24-byte budget through the launch plan. The fixture-local call
still reports 25 bytes written. The collector refuses the record with
`OutputLimit`, while the supervisor still holds the original endpoint.
The supervisor then closes ingress and retires its synthetic guest.
The collector returns `Rejected` and exposes neither stdout nor a status.

~~~text
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_windows_compat=ARTIFACTS/libmrml_windows_compat.rlib --extern mrml_windows_compat_pe=ARTIFACTS/libmrml_windows_compat_pe.rlib --extern mrml_windows_compat_result=ARTIFACTS/libmrml_windows_compat_result.rlib --extern mrml_kernel=ARTIFACTS/libmrml_kernel.rlib --extern mrml_crypto=ARTIFACTS/libmrml_crypto__core.rlib packages/doors/core/fixtures/replay_x64_calls.rs -o REPLAY
REPLAY console.exe
REPLAY console.exe --console-mode
REPLAY console.exe --console-text
REPLAY console.exe --command-line-readout
~~~

The console-mode replay uses the original PE's 25-byte payload, the same
admitted GetStdHandle/WriteFile/ExitProcess imports, and the ordinary
exit status 37. The harness explicitly grants read-only screen-buffer
mode and calls GetConsoleMode with the synthetic stdout handle before
WriteFile. It requires mode 0x00000003 with no output event. The two
adjacent DWORD destinations start with sentinel bytes. After the calls,
only those slots may differ from the original stack. The collector uses
the original 25-byte budget and accepts the same output and exit as
the ordinary replay.

The optional console-text replay still uses the exact original PE for
its three admitted imports and checked launch description. A separate
read-only window supplies synthetic little-endian UTF-16 for an explicit
`WriteConsoleW` fixture call. The existing collector records seven UTF-8
bytes, the call reports four UTF-16 code units, and the replay retains
exit status `0x01020325`. The read-only window also carries the original
startup string in little-endian UTF-16. The replay checks that two
`GetCommandLineW` calls return its exact guest address. Before requesting
a stdout handle, the fixture checks that its session grant reports code
page 65001 and that a detached session returns zero. The readable screen
buffer then reports mode `0x00000003` in its own DWORD slot. These queries
emit no result events, so the original sequence and byte budget apply to
the write and exit. The PE's bytes remain data-only.

The command-line readout passes the address returned by `GetCommandLineW`
directly to `WriteConsoleW`. The collector checks the fixed quoted program
path, Unicode text, tabs, and trailing spaces against the original UTF-8
bytes. The write count excludes the final UTF-16 NUL. The replay uses the
same synthetic stdout grant and checks exit status `0x01020325`.

Before console replay, the checker evaluates the synthetic startup queries
against fixture views of the exact inspected PE. It checks the main-image
address and name and the golden 104-byte `GetStartupInfoW` record. The
startup-info destination ends at the writable window boundary, immediately
after the active callee frame. The frame bytes stay intact and the query
produces no result event.

The synthetic check exercises the documented ABI subset. Runtime admission
would need a real guest from the generic `ApplicationMicrovmFactory` for
the exact `IsolationApplicationSpec` and its `ApplicationMicrovmEndpoint`.
The hosted owners already compare the retained endpoint's specification
and the staged `ApplicationLaunch` artifact measurement and generation
through `MicrovmProjectionRequirements::matches_application`. The real
factory still needs the measured image, owner-admitted RAM and vCPU
reservation, and the exact console transport descriptor with its
capability. The backend resource owner must associate the installed
mappings and prepared stack with the matching `ActiveMicrovmProjectionPlan`
before transferring control. Publication also requires authenticated
ingress and owner-confirmed retirement of that same projection.
[Owner and handoff details](../packages/doors/LIFECYCLE.md)

## Original IAT slot replay

Pass `--iat-slots` after the original PE path to the hosted Rust replay.
The fixture selects `GetStdHandle` at RVA `0x21d8`, `WriteFile` at
`0x21e0`, and `ExitProcess` at `0x21d0`, then checks the exact capture,
DWORD count and full-width terminal value with the existing result collector.
With no mode argument the replay continues using semantic order.

Pass `--iat-slot-refusal` to check the same selection path with the unbound
terminator slot and with two known slots in the wrong roles. Both cases
return before touching the caller's sentinel-filled output slice. The
ordinary image is still read as data, and all calls and retirement in
this replay are synthetic.

Pass `--iat-missing-terminal` to stage the same 25 stdout bytes at the
selected endpoint without supplying an `ExitProcess` event. The fixture
checks the DWORD write count, closes local ingress, and separately retires
that endpoint in the hosted model. Validation returns `MissingTermination`
and a repeat returns `Finished`. The staged output is unavailable as a result.
