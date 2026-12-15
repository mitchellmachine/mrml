# Windows console fixture checkpoint

The interoperability target is one first-party x86-64 PE32+ fixture and one
first-party MRML compatibility guest. This checkpoint exercises named import
selection and typed guest-local console and exit state in hosted tests. The
Windows reference executable supplies observable ABI behavior for the same
fixture. It is separate from the MRML runtime and does not confer launch or
resource authority.

## Public interface references

The Wine 11.0 tag resolves to
[`db11d0fe6a169c457e23d007e20404643d067aa8`](https://github.com/wine-mirror/wine/commit/db11d0fe6a169c457e23d007e20404643d067aa8).
The sources below were read from the public mirror at that commit. Each linked
C file carries LGPL-2.1-or-later in its header.

| Reference | Observable interface or test hypothesis |
| --- | --- |
| Wine [ntdll/loader.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/ntdll/loader.c), Microsoft [PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) and [Windows x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) | A PE image can name its required DLL and entry point in its import metadata. The test inspects the reference for three named imports. The fixture resolver accepts only those names from `kernel32.dll`, comparing the DLL name without ASCII case sensitivity and the function name exactly. |
| Wine [kernelbase/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/process.c), Microsoft [GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle) | `STD_OUTPUT_HANDLE` selects the current process's standard output. The reference inherits a redirected output handle. The MRML fixture issues its own output handle when the instance has an output grant. |
| Wine [kernelbase/file.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/file.c), Microsoft [WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile) | The reference submits a byte buffer and exact byte count to a synchronous handle and checks the reported count. The prospective MRML guest is expected to produce the same bytes. Its current in-memory fixture rejects an over-budget write in full as a fixture policy. |
| Wine [kernel32/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernel32/process.c) and [server/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/server/process.c), Microsoft [ExitProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-exitprocess) | The caller supplies a 32-bit termination status. The parent observes the chosen nonzero code and an MRML fixture instance records its first exit as terminal. |
| Wine [kernelbase/console.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/console.c) and [server/console.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/server/console.c), [gVisor security architecture](https://gvisor.dev/docs/architecture_guide/intro/) | Console operations and process lifetime can be handled separately. MRML keeps Windows-facing state in the compatibility guest and will project only launch-granted authority. The gVisor reference is conceptual. |

The project source and synthetic payload were written in this checkpoint from
those public interface facts and the existing MRML capability model. The same
session read the references and wrote the fixture, so this was a single-team
implementation. There is no imported source, upstream test data, or Wine,
gVisor, Windows runtime binary, or guest OS dependency in the MRML crate.
The Windows reference calls the system APIs through documented imports.

The original typed fixture accepted already decoded import names. The later
[PE inspector](WINE_PE_INSPECTION.md) reads the declared names and IAT
slots from the exact reference image. The [hosted x64 replay](WINE_X64_OFFLINE_REPLAY.md)
dispatches those typed operations with synthetic call frames and checked
byte windows. The ordinary `PeImage` loader still refuses imports. The
data-only inspection and hosted replay establish neither installed PE
admission nor execution through a guest ABI entry stub.

## Replay and evidence

From the checkout on Windows after selecting standalone Oracle 6
(`725c06fe9f32c87125361fadd06faa19be82ee0a`), use the pinned rustc and bundled
linker for the specialized Windows control. The ordinary MRML hosted test
entry point is `mrml test org.mrml.library.windows-compat --target windows --release`.

~~~powershell
New-Item -ItemType Directory -Force target/doors/reference | Out-Null
rustc --edition 2024 --target x86_64-pc-windows-gnullvm -D warnings -C panic=abort -C opt-level=2 -C default-linker-libraries=no -C link-arg=-nostartfiles -C link-arg=-Wl,--entry,fixture_entry -C link-arg=-Wl,--subsystem,console -C link-arg=-Wl,--no-insert-timestamp packages/doors/core/fixtures/console.rs -o target/doors/reference/console.exe
& "$env:MRML_ORACLE6_ROOT/llvm-mingw/bin/llvm-readobj.exe" --file-headers --coff-imports target/doors/reference/console.exe
~~~

Launch the new executable with stdout and stderr redirected and read each as
bytes. On Windows 10.0.26300.0 the linked reference had SHA-256
`ae0d30da4fbcaea943bf4e10e0e52ff2a44ba97228f55ffe4458857f1b0a1856` and imported
only GetStdHandle, WriteFile and ExitProcess from `kernel32.dll`.
It wrote `4d524d4c20504520636f6e736f6c6520666978747572650d0a` to stdout,
wrote zero bytes to stderr and exited with status 37. This was an ordinary
native Windows process using the documented API.

The same six hosted tests passed on Windows and on Debian 13 WSL ext4 as
non-root `q`, using Oracle 6 r2 at
`725c06fe9f32c87125361fadd06faa19be82ee0a`. Run
`mrml test org.mrml.library.windows-compat --target linux --release`
for the Linux replay. The tests cover the exact bytes and exit code,
unsupported import names, sibling and replacement handles, missing grants
and cumulative bounds. The release build of this library using
`mrml build org.mrml.library.windows-compat --target native --release`
compiled for `x86_64-unknown-none`. Gigakernel, KVM and WHPX runtime
qualification remains pending.

## Hosted stdout progress

The [portable stdout helper](../packages/doors/core/src/lib.rs) accepts the
prefix that fits the current fixture's stdout buffer and returns its byte
count. A full buffer returns zero progress, and a zero-byte request succeeds
with zero progress. A caller retains any unwritten suffix. The helper
requires the existing fixture-issued stdout token and running state. The
synchronous `WriteFile` adapter still accepts an entire request or refuses
it in full. Microsoft's short-write example concerns a nonblocking
byte-mode pipe. [WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile)

The [hosted developer program](../packages/doors/core/fixtures/hosted_stdout_prefix.rs)
uses two separate stdout grants. A short write fills the first buffer,
while the second accepts its own bytes. Retrying the first suffix yields
zero progress. The standard-error selector is unsupported for both
fixtures, and the exit values are supplied to the two fixture instances.
[GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle) ·
[Modeled stderr collector coverage](WINE_APPLICATION_RESULT.md#hosted-stderr-reference)

Build `org.mrml.library.windows-compat` with the pinned MRML frontend
using `--target windows --release` or `--target linux --release`. Set
`ARTIFACTS` to that host's `target/mrml-native/<host>/release` directory.
Use pinned `RUSTC` and set `TARGET` to `x86_64-pc-windows-gnullvm` or
`x86_64-unknown-linux-gnu`. On Windows, set `LINKER` to the bundled
`x86_64-w64-mingw32-clang.exe` and give `REPLAY` an `.exe` suffix. On
Debian, use `/usr/bin/cc`. Run the hosted program with no arguments.

~~~text
RUSTC --edition 2024 --target TARGET -D warnings -C linker=LINKER -C panic=abort -C opt-level=3 -L dependency=ARTIFACTS --extern mrml_windows_compat=ARTIFACTS/libmrml_windows_compat.rlib packages/doors/core/fixtures/hosted_stdout_prefix.rs -o REPLAY
REPLAY
~~~

Expected stdout:

~~~text
first stdout: "alp", accepted 3/5, retry 0, empty 0
second stdout: "note", accepted 4/4
stderr: unsupported for both sessions
modeled exits: 0, 37
~~~

The program exercises caller-owned buffers and typed fixture results.
Live standard-handle delivery, native rendering, and authenticated
termination still require their respective owners.

## Explicit hosted stderr grant

[HostedConsole](../packages/doors/core/src/hosted.rs) accepts separate
optional mutable slices for stdout and stderr. A supplied stderr slice
gets its own typed token, bound to the session. Its length and the
fixture ceiling bound accepted bytes independently from stdout. Each
prefix write reports the accepted count so the caller can retain its
suffix. An explicitly granted empty stderr buffer reports zero progress.
A session with no stderr grant still refuses the standard-error selector.

The [two-stream developer program](../packages/doors/core/fixtures/hosted_console_streams.rs)
interleaves writes on two hosted sessions with different stream budgets.
It demonstrates that one stream can be full while the other stream and
the other session accept their own bytes. Use the pinned build and link
recipe in [Hosted stdout progress](#hosted-stdout-progress), with
`packages/doors/core/fixtures/hosted_console_streams.rs` as the source.

Expected stdout:

~~~text
first stdout: "alp", accepted 3/5, retry 0
first stderr: "wa", accepted 2/4, retry 0
second stdout: "n", accepted 1/4, retry 0
second stderr: "diag", accepted 4/5, retry 0
modeled exits: 0, 37
~~~

The separate stderr token is for caller-owned memory in this hosted
wrapper. Guest-local `GetStdHandle` still resolves only stdout. The
[modeled stderr collector](WINE_APPLICATION_RESULT.md#hosted-stderr-reference)
has a separate owner contract for lifecycle and result sequencing.

## Explicit hosted stdin grant

The hosted owner can lend [HostedConsole](../packages/doors/core/src/hosted.rs)
an immutable, finite input slice alongside its independent stdout and
stderr buffers. `stdin_handle` returns a session-local token only when the
input was granted. Each `read_stdin` copies the available prefix that fits
the destination and advances only the input cursor. An empty destination
reports an empty request. A nonempty request on exhausted input reports
stable EOF. An absent grant reports `ConsoleNotGranted` when asked for its
token, while an explicitly granted empty slice can be read to EOF.

The numeric `STD_INPUT_HANDLE` selector remains unsupported. The hosted
read uses the separate token. Guest `ReadFile` and `ReadConsole` dispatch,
line input, and installed stdin delivery require their own ABI and owner
work. The hosted results describe only the lent byte slice.
[GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle) ·
[ReadFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile) ·
[ReadConsole](https://learn.microsoft.com/en-us/windows/console/readconsole)

Run the [hosted input developer program](../packages/doors/core/fixtures/hosted_console_input.rs)
with the pinned build and link recipe in [Hosted stdout progress](#hosted-stdout-progress),
using `packages/doors/core/fixtures/hosted_console_input.rs` as the source.
The program interleaves two sessions with separate input cursors and
output budgets. The first stdout accepts only part of its final chunk,
then accepts zero bytes when retried. Its stderr fills while the second
session still accepts output. The first session reaches EOF and exits
before the second reads its remaining input and supplies its own exit.
The program also checks absent hosted grants and the guest-facing
fixture's refusal of both numeric input and error selectors.

Expected stdout:

~~~text
session A: read 4+2, stable EOF, stdout "alpha", stderr "wa", exit 0x00000025
session B: read 2+4, EOF, stdout "ready\n", stderr "ok\n", exit 0x80000025
no hosted stdin or stderr grant: refused
guest numeric stdin and stderr selectors: unsupported
~~~

The example uses caller-owned slices and modeled exit values.
Installed stream delivery, launch, and authentic exit and retirement
evidence remain owner responsibilities.


## Backend readiness

| Backend | Existing MRML path at the verified baseline | Windows guest status and next dependency |
| --- | --- | --- |
| Linux KVM | `PreparedKvmGuest` and the signed `application-aslr-probe` stage and map a private app image. The runner checks the ordered signed-kernel markers and a fixed authenticated CPL3 exit marker before teardown. | Unverified. Admit the common compatibility guest, attach its bounded console through an application interface or IPC projection, and observe its authenticated 32-bit exit status through KVM before retirement. |
| Windows WHPX (MRML WHP) | `PreparedWhpGuest` uses the same application launch and projection contracts and checks the same signed-kernel and exit markers. The runner also checks the diagnostic framebuffer was untouched before teardown. | Unverified. Carry the identical guest image and console projection through WHP and verify the same bytes, exit status and retirement. The ordinary Windows reference run is separate evidence. |
| Native Gigakernel | The VMX/EPT substrate provides VMCS setup, mapped execution, exit dispatch and lifecycle primitives. The source review found no corresponding native compatibility-guest launch route. | Unverified. Implement a native application factory over the VMX/EPT lifecycle and bind the same admitted image, projected console and authenticated exit through it. Physical strict validation requires approved hardware and separate evidence. |

All lanes need the same guest image digest, console byte budget, verified exit
status, refusals, and retirement evidence. The existing marker tests establish
a path to investigate. The shared console endpoint and arbitrary 32-bit
authenticated exit for this profile remain pending. Any later hosted VM
validation uses a non-strict diagnostic profile.
