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

`ApplicationResultCollector::ingress_state()` separately reports whether this
collector closed its admitted route. An `AwaitingValidation` result may still
have open ingress; after closure it still lacks the exact guest teardown
receipt until validation succeeds. `Closed` is a read-only hosted observation,
not proof of native backing or projection retirement and not permission to
publish the result.

An ordinary hosted caller can therefore observe three separate facts:

| Observation | After a terminal record | After route closure | After local validation |
| --- | --- | --- | --- |
| Collector ingress | `Open` | `Closed` | `Closed` |
| Collector result | `AwaitingValidation` | `AwaitingValidation` | `Validated` |
| Native backing retirement | Not observed by this collector | Not observed by this collector | Not observed by this collector |

The final row requires a separate, same-launch resource owner's evidence.
Neither `Closed` nor `Validated` changes it. The hosted control uses the
original admitted route and guest owner; it does not run a guest or issue a
native release receipt.

The ordinary hosted result test prints one read-only failure/cleanup line:
`ingress=Closed result=Unavailable backing=unknown installed_admission=not_checked hardware=not_checked`.
It derives the first two fields from the same collector after route closure.
The remaining fields are explicit absences, not checks performed by the
collector. Accepted local validation likewise leaves backing unknown.

For a copied hosted preflight line, an application-isolation diagnostic, and
that hosted result readout, `mrml summarize-launcher-observations
PREFLIGHT_LINE ADMISSION_LINE RESULT_LINE` prints one opt-in machine line.
It validates each input's existing shape and reports `preflight` as
`reported_accept`, `reported_refusal`, or `incomplete`; `admission` is only
`reported_placement_pass`. The route and result fields describe the local
collector. `cleanup=not_checked`, `backing=unknown`,
`installed_admission=not_checked`, `hardware=not_checked`, and
`report_trust=untrusted` remain explicit even for a validated hosted result.
The preflight line has no launch identity and the hosted result line has no
generation, so `association=unverified` remains explicit even when an operator
places the lines together. A different valid generation cannot be recognized
or certified as matching through this summary.
An inconsistent route/result pair or a caller-supplied backing claim is
refused. The result argument must be one complete row in the supported hosted
format; missing required fields, extra fields, and multiple rows are refused.
A complete-looking prefix of a lost capture cannot be detected without an
owner-issued capture boundary and remains untrusted. This command neither
reads an owner nor changes the existing human
preflight, application-isolation, or runner output.

The separate hosted replay fixture owns its bounded input reader. Its positive
control observes EOF at the exact cap; one extra byte and an interrupted read
are distinct refusals. A fixture-local collector control shows that an owned
read or format refusal leaves the synthetic guest requiring ordinary route
closure and retirement, and that a later valid report uses a different
endpoint. These controls do not authenticate a copied row or establish native
backing release.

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

## Hosted runner exit-status boundary

The [x64 fixture](../packages/doors/core/src/x64/mod.rs#L42-L50) emits
`GuestResultEvent::Exit(u32)`. The collector
[stages that value](../packages/doors/result/src/lib.rs#L120-L146) and
[returns it after local teardown validation](../packages/doors/result/src/lib.rs#L197-L223).
This is a typed in-memory handoff. It has no shared serialized application
result format. The [existing collector test](../packages/doors/result/src/tests.rs#L66-L101)
checks both `0x01020325` and `u32::MAX`.

The [KVM I/O decoder](../packages/system/vmm/kvm/src/abi.rs#L193-L213)
reads all four bytes of a four-byte write into
[`VmExit::Io.value: u32`](../packages/system/kernel/src/vm.rs#L859-L864).
The [WHPX I/O decoder](../packages/system/vmm/whp/src/abi.rs#L235-L269)
keeps all 32 low bits of RAX for that width. Each decoder reports a vCPU
stop. Neither supplies a Doors application result.

- **KVM.** The [application probe](../packages/tools/vmm/kvm-run/src/main.rs#L4118-L4152)
  checks six ordered markers and requires a final four-byte write with
  value `1`. It replaces that event with `VmExit::Halted`. The
  [guest owner's finish method](../packages/tools/vmm/kvm-run/src/main.rs#L871-L892)
  retires the route and passes the guest receipt to projection cleanup,
  returning `Result<()>`.
- **WHPX.** The [application probe](../packages/tools/vmm/whp-run/src/main.rs#L3868-L3918)
  checks the same six markers and final value `1`, checks the framebuffer
  marker, calls [the guest owner's finish method](../packages/tools/vmm/whp-run/src/main.rs#L813-L834),
  and returns `Ok(())`. That finish method also uses the guest receipt for
  projection cleanup and returns `Result<()>`.

The final marker validates probe completion. It carries no application
exit status to the collector. Both runners use the
[MRML process entry point](../packages/libraries/runtime/src/lib.rs#L134-L144),
which maps normal runner completion to host status `0` and runner errors
to `1`. The replay below separately demonstrates the Unix child-status
limit without deriving the guest value from a wait status.

Launcher needs an authenticated terminal record from the owner of the
exact admitted endpoint and launch generation, carrying the unchanged
`u32` to the collector before ingress closes. Live publication still
depends on the matching projection retirement described above. The
source interfaces and hosted replay establish no live Doors result
transport.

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

Run `REPLAY --high-bit-result-control` for the synthetic high-bit check. It
prints `native_host_control_status=0x01020325` on Windows or
`native_host_control_status=0x00000025` on Debian, followed by
`guest_exit_code=0x80000000 stdout_bytes=0`. The replay command itself exits
with status zero. This mode takes no PE or capture file.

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
