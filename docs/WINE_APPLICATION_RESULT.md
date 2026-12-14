# MRML Doors console and exit result

The [Doors result collector](../packages/doors/result/mrml.toml) validates
bounded console and exit records for one admitted application route. It
checks the host-assigned `ApplicationMicrovmEndpoint` and the route's live
slot in the supervisor's authoritative admission table. A future adapter
must obtain the source from authenticated ingress. The hosted replay uses
the ordinary application lifecycle with an inert unit-valued guest.

Records start at sequence zero. Each stdout record must be nonempty and
consume part of a grant of at most 4096 bytes. A zero-byte grant still
permits termination. One terminal record carries the full unsigned 32-bit
Windows exit code. A wrong endpoint, stale admission, invalid sequence,
excess bytes, or a record after termination discards the staged result.
Selected bytes and the exit code become available for local validation once
the ingress route is closed and the exact guest teardown receipt has been
checked. The collector permits one successful validation.

Use `ApplicationResultCollector::state()` for a read-only view of local
validation progress. `Receiving` covers the period while stdout may be
staged. `AwaitingValidation` means an exit has been recorded and the
collector still needs closed ingress and an exact teardown receipt before
it can yield the result. `Validated` means the one successful validation
call already handed the caller its result. `Unavailable` means this
collector can no longer yield one. The observation carries no record bytes
or exit value.

## Live publication boundary

Live publication also requires matching projection retirement. The common
`PreparedMicrovmApplicationBackend::retire_guest` returns a typed
`RetiredApplicationMicrovm` for one endpoint. The existing
[KVM](../packages/tools/vmm/kvm-run/src/main.rs) and
[WHP](../packages/tools/vmm/whp-run/src/main.rs) projection owners consume
that receipt in `KvmApplicationProjection::finish` and
`WhpApplicationProjection::finish`. They revoke projected capabilities
and release RAM and vCPUs. Their completion is `Result<()>`. Doors needs
a typed receipt issued by the generic lifecycle owner after successful
retirement of the exact launch and projection. The native Gigakernel
adapter still needs to connect a Doors application route to that lifecycle.
The current collector yields validation data only. Live custody and
publication remain pending on all three backends.

## Hosted replay

Use Oracle 6 r2 at `725c06fe9f32c87125361fadd06faa19be82ee0a`. Run
`mrml test org.mrml.library.windows-compat-result --target windows --release`
on Windows or use `--target linux` as a non-root user on Debian 13 WSL ext4.
The tests cover the fixture bytes, the unsigned range, sibling and stale
launches, duplicate termination, sequencing, budget bounds and exact
teardown. The library also supports a freestanding build via
`mrml build org.mrml.library.windows-compat-result --target native --release`.

The original first-party PE has SHA-256
`ae0d30da4fbcaea943bf4e10e0e52ff2a44ba97228f55ffe4458857f1b0a1856`.
The [Windows reference](WINE_CONSOLE_CHECKPOINT.md#replay-and-evidence)
wrote `MRML PE console fixture\r\n` (25 bytes) with empty stderr and exit
37. The synthetic replay checks the original PE digest and its captured
stdout. A separate first-party child attempts to exit with `0x01020325`.
On Linux the parent sees the low eight bits through `WEXITSTATUS`. The
collector receives the independent full guest value on either host.
[Windows GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess) ·
[Linux wait(2)](https://www.man7.org/linux/man-pages/man2/waitid.2.html)

| Observation | Windows | Debian 13 WSL |
| --- | ---: | ---: |
| Original fixture result | `0x00000025` | `0x00000025` |
| Control guest result | `0x01020325` | `0x01020325` |
| Native control child status | `0x01020325` | `0x00000025` |
| Host replay runner status | `0` | `0` |

After the package tests, use the corresponding artifact directory
`target/mrml-native/windows/release` or `target/mrml-native/linux/release`
for `ARTIFACTS`. Save the captured Windows stdout as raw bytes.
The replay reads the preserved PE as input data.

~~~text
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_windows_compat_result=ARTIFACTS/libmrml_windows_compat_result.rlib --extern mrml_kernel=ARTIFACTS/libmrml_kernel.rlib --extern mrml_crypto=ARTIFACTS/libmrml_crypto__core.rlib packages/doors/result/fixtures/replay_result.rs -o REPLAY
REPLAY console.exe stdout.bin 37
~~~

## Hosted stderr reference

The result unit tests exercise a separate, bounded stderr grant in the
hosted test model. Its buffer is bound to the same synthetic application
endpoint as stdout. Interleaved writes share the existing collector
sequence, with independent counts and bytes. The second test verifies
stderr with a zero stdout budget. Both tests obtain their result after
ingress closure and the existing synthetic guest teardown.

The guest-local Win32 model grants one stdout handle. Its dispatcher emits
stdout and exit events, and the launch plan requests a stdout budget.
The hosted stderr grant uses a typed test value with no Win32 handle or
import. The test module shares the collector's private record checks and
does not add a variant to its public event type.

An installed stderr channel would need the application owner to authorize
a separate sink and limit, and the ABI adapter to resolve an independently
issued stderr handle to that sink. The host ingress owner would then bind
a distinct stderr event and the shared sequence to the authenticated
launch endpoint and projection. Publication still depends on the exact
application image handoff and same-launch projection retirement.
