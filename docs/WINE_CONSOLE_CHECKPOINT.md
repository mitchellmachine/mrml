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

## Hosted process startup environment

The [hosted startup module](../packages/doors/core/src/hosted_startup.rs)
borrows a complete UTF-16 environment block supplied by its caller.
Entries use `name=value`, separated by NUL code units, and the block
ends with two NUL code units. The fixture accepts at most 4,096 code
units, including those terminators. An empty block is two NUL code
units. The hosted profile accepts Unicode alphanumeric names and
underscores in strictly increasing UTF-16 ordinal order after case
mapping. It uses the pinned Rust Unicode tables to uppercase a scalar
when that produces a single scalar. It preserves scalars whose uppercase
mapping expands, and compares without normalization or locale rules.
Duplicate keys, drive-current-directory entries such as `=C:`, and
malformed UTF-16 are refused. Values preserve their exact units and may
include an equal sign. Lookup distinguishes an empty value from a
missing variable.
[CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) ·
[Changing Environment Variables](https://learn.microsoft.com/en-us/windows/win32/procthread/changing-environment-variables)

Run the [hosted startup developer program](../packages/doors/core/fixtures/hosted_startup_environment.rs)
against the pinned Core library for the current host. Build
`mrml build org.mrml.library.windows-compat --target windows --release`
on Windows or choose `--target linux` on Debian. Set `ARTIFACTS` to
`target/mrml-native/<host>/release`. Use the pinned Rust toolchain and
`TARGET` of `x86_64-pc-windows-gnullvm` or `x86_64-unknown-linux-gnu`.
Set `LINKER` to the bundled Windows Clang linker or `/usr/bin/cc` on
Debian. On Windows give `DEMO` an `.exe` suffix.

~~~text
RUSTC --edition 2024 --target TARGET -D warnings -C panic=abort -C linker=LINKER -L dependency=ARTIFACTS --extern mrml_windows_compat=ARTIFACTS/libmrml_windows_compat.rlib packages/doors/core/fixtures/hosted_startup_environment.rs -o DEMO
DEMO
~~~

The program uses the fixture's existing quoted argument parsing and
stdout grant. Its host process exits successfully and prints the
separately modeled 32-bit exit value.

~~~text
Olá 🌍, Ada Lovelace!
environment: EMPTY present, MISSING absent
modeled exit: 0x80000025
~~~

The module models explicit startup data only. Environment inheritance,
Windows environment API dispatch, guest startup backing, and native
launch and retirement remain outside this fixture.

### Copy a hosted environment value

After hosted startup validation, call
`StartupSession::environment().read_value_into(name, destination)` to
copy a variable by its case-insensitive name. A successful copy reports the
number of UTF-16 units before the NUL. On a short buffer the required count
includes the NUL, and the hosted read leaves the buffer intact. An absent
name returns `Missing`. A present empty value needs one unit and writes
a NUL with `Written(0)`. The query uses only the session-owned environment.
[GetEnvironmentVariableW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getenvironmentvariablew)

Run the [startup query developer program](../packages/doors/core/fixtures/hosted_startup_queries.rs)
with the pinned recipe in this section, using that program's source path.
It reads the exact original command line, current directory, and environment
of two hosted sessions. It checks the copy against raw UTF-16 units, including
a surrogate pair. It also repairs an invalid value and retries startup without
changing the existing session or touching the refused session's output grant.

~~~text
startup snapshots: first 3 environment units, peer 4; exact UTF-16
short buffer unchanged; empty present in first and absent in peer
invalid UTF-16 refused, peer startup succeeded after repair
~~~

### Query with a caller-supplied wide environment name

Use `read_wide_value_into` when a hosted caller already has a NUL-terminated
UTF-16 name. It accepts the block's Unicode alphanumeric and underscore
profile and uses the same ordinal lookup as `read_value_into`.
The name length is bounded by what can fit in one valid environment block.
A missing terminator, unsupported spelling, or oversized name is refused
before the destination changes. A valid absent name still yields `Missing`.
The existing short-buffer and exact-fit counts apply to the value copy.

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

The opt-in `HostedConsole::write_prefix_with_status` reports the accepted
byte prefix as a DWORD. A short count or zero progress is successful
in this hosted profile. A foreign output token reports
`ERROR_INVALID_HANDLE` (6) and accepts no bytes. Other fixture
refusals remain typed fixture errors. Status is returned to the
caller without setting guest or host last-error state, and the
modeled exit DWORD is observed separately.
[WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile) ·
[System error codes](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-)

## Closing a hosted output token

`HostedConsole::close_output` closes one explicitly granted stdout or
stderr token during a running session. Reads of the accepted prefix
through `stdout` or `stderr` still see the captured bytes. The sibling
output remains writable, including when a caller closes an empty
grant. The closed token returns `InvalidHandle` on another close or
write. A foreign token receives the same refusal and changes neither
buffer. Hosted lookup for the closed stream returns
`ConsoleNotGranted`. After exit, stream operations retain the existing
`Exited` refusal.
[CloseHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle)

Use the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress)
with the [output lifetime developer program](../packages/doors/core/fixtures/hosted_output_close.rs)
as its source. The program closes stdout in one session and stderr in
another. It captures the sibling writes and checks both caller buffers
after the fixture releases them.

~~~text
first stdout closed: left; stderr continued: warn
second stderr closed: right; stdout continued: ok
modeled exits: 0x00000006, 0xdeadbeef; owner buffers unchanged after drop
~~~

Hosted output closure leaves modeled exit to its existing owner and
does not close an OS handle, grant guest numeric stdin or stderr, or
supply installed retirement evidence.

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

## Closing a hosted stdin token

The hosted console's `close_stdin` ends the grant selected by the
session's current typed stdin token. It discards unread bytes. An open
token can continue reporting EOF without consuming anything. Once
closed, the old token returns `InvalidHandle` on a read or another
close, including a read with an empty destination. Looking up a token
then reports `ConsoleNotGranted`. A foreign token has no effect, and a
session that has exited retains its existing `Exited` refusal.
[CloseHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle)

Closing a hosted input leaves the granted stdout and stderr buffers,
the other sessions, and the modeled process lifetime intact. The
numeric guest stdin and stderr selectors remain unsupported. This
operation is local to a hosted token and performs no OS handle close,
guest call, or ownership transfer.

Use the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress)
with the [input lifetime developer program](../packages/doors/core/fixtures/hosted_stdin_close.rs)
as its source. The first session closes input after two EOF reads. The
second session closes with one unread byte, and both sessions continue
writing to their own stdout and stderr.

~~~text
first stdin: ab, EOF twice, closed; stdout: ab; stderr: L
second stdin: xy, closed before z; stdout: xy; stderr: R
modeled exits: 0x80000103, 0xdeadbeef
~~~

The developer program exits successfully and reports the modeled DWORDs.

### Observe hosted input without a read

`HostedConsole::stdin_state` takes the existing typed stdin token and
returns a snapshot of the finite input extent. `BytesRemaining` carries
the positive number of unread bytes in that session. `Eof` covers an
exhausted grant, including an explicitly granted empty slice. A short
read reduces the count by the bytes copied. An empty request leaves it
intact. Observation preserves the cursor, both output streams, and the
modeled exit state.

Use `stdin_handle` to distinguish absence of a grant. A state query
with a foreign or closed token returns `InvalidHandle`. After modeled
exit a query returns `Exited` before looking up the token. The input
lifetime developer program checks these results across independently
owned sessions and keeps its existing stdout transcript.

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


## Hosted startup current directory

The [current-directory value](../packages/doors/core/src/current_directory.rs)
borrows an explicit, NUL-terminated UTF-16 startup path supplied by the
caller. The fixture accepts ordinary, fully qualified drive paths such
as Q:\Atelier\Café, including drive roots. Its 260-unit limit includes
the terminator. It refuses UNC and device paths, drive-relative paths,
forward slashes, empty components, dot components, trailing spaces or
periods, and malformed UTF-16. Only a drive root may end in a backslash.
It preserves the supplied spelling and does not resolve paths, inspect
the filesystem, inherit the host directory, or issue a file grant.
[CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)

The hosted readout follows the wide GetCurrentDirectory count
convention. A successful copy writes the NUL and reports the number
of preceding UTF-16 units. A short destination yields the required
capacity including the NUL and stays untouched under this fixture's
contract. There is no guest API dispatch or directory mutation.
[GetCurrentDirectory](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getcurrentdirectory)

Run the [hosted directory developer program](../packages/doors/core/fixtures/hosted_current_directory.rs)
using the pinned Core build and link recipe in
[Hosted stdout progress](#hosted-stdout-progress), substituting the
directory program's source path. The program supplies an empty
argument and a Unicode argument to the existing argument parser,
checks the directory's exact readout, and writes this text using the
existing in-memory stdout grant.

~~~text
directory: Q:\Atelier\Café
argv[1]: <empty>
argv[2]: 雪 🌿
modeled exit: 0x80000025
~~~

The developer process exits successfully. Its printed DWORD is the
fixture's modeled exit. Installed startup backing and authenticated
launch, terminal output, and retirement remain owner work.

## Joined hosted startup workflow

The [joined startup program](../packages/doors/core/fixtures/hosted_process_startup.rs)
uses the existing quoted command-line parser, the explicit environment
block, and the current-directory readout in one in-memory workflow.
The caller supplies all three UTF-16 inputs. The program verifies a
present empty environment value, an absent name, a case-insensitive
lookup with a Unicode value, and an empty argument followed by a
Unicode argument. It queries the directory's capacity, checks that
a short destination is untouched, and reads the exact capacity
including its terminator.

Use the pinned Core build and link recipe in
[Hosted stdout progress](#hosted-stdout-progress) with
`packages/doors/core/fixtures/hosted_process_startup.rs` as the program
source. The ordinary host program exits successfully and prints the
fixture's modeled DWORD separately.

~~~text
directory: Q:\Atelier\Café (16 units including NUL)
argv[1]: <empty>
Olá 🌍, 雪 🌿!
modeled exit: 0x80000025
~~~

The Windows guest-facing fixture's numeric stdin and stderr selectors
still refuse those requests. The hosted stream grants remain separate,
as do startup metadata and stdout ownership. Installed argument,
environment, and directory backing, guest execution, authenticated
terminal output, and retirement evidence remain unverified.

### Copy the hosted command line

The session's `process().command_line()` view provides the original
UTF-16 string and parsed arguments. Its `read_into` method copies the
original spelling, spacing, and quoting into a caller buffer. A short
buffer stays untouched and reports the required count including the NUL.
A successful copy writes the NUL and reports the preceding UTF-16 units.
This is a hosted buffer API. The native API returns a system-owned pointer.
[GetCommandLineW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getcommandlinew)

Use the [startup surface developer program](../packages/doors/core/fixtures/hosted_startup_surface.rs)
with the pinned build recipe in [Hosted stdout progress](#hosted-stdout-progress).
The caller checks two independently owned command lines and directories.
Use `read_argument_into(index, destination)` on the same command-line
view to copy a single parsed argument, starting at argv[0]. An absent
index returns `None`. A present empty argument requires one UTF-16 unit
and returns `Some(Written(0))` after writing a NUL. Short destinations
report the count including the NUL and stay unmodified. Successful
copies report the count before the NUL and preserve the unused suffix.
The example checks these results and Unicode environment lookups using
both independently owned snapshots.

~~~text
two command lines and directories copied with exact UTF-16 lengths
refused environment names left the buffer intact; valid retry stayed session-local
~~~

## Independent hosted startup sessions

The [hosted startup session](../packages/doors/core/src/startup_session.rs)
validates the explicit UTF-16 command line, environment, and directory
before returning a session. Its process fixture owns the parsed
arguments, and the session copies the environment and directory into
bounded internal storage. The caller may reuse those source buffers
as soon as startup succeeds. The session borrows only its explicitly
supplied stdout buffer. A session started without stdout has no stdout
grant, regardless of the startup values it receives. The model never
fills omitted data from the host.
[CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)

Use the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress)
with the [session developer program](../packages/doors/core/fixtures/hosted_startup_sessions.rs)
as the source. It reuses the same allocations for two startup inputs,
clears the inputs after startup, and verifies each preserved snapshot
and its independent captured output and exit. Both sessions have an
empty argument and a Unicode argument. One supplies an empty
environment value and the other leaves the name absent.

~~~text
first: Q:\Atelier\Café | Olá 🌍, 雪 🌿! | EMPTY=present
second: R:\Lab\Zürich | Hej 🌙, Émile 🧭! | EMPTY=absent
modeled exits: 0x80000025, 0xdeadbeef
~~~

The standalone host program exits successfully. The printed DWORDs are
fixture state. Installed startup backing, native process creation, and
authenticated terminal and retirement evidence require their owning
interfaces.

## Hosted exit readiness

A hosted startup session can observe its modeled exit without waiting.
Its first observation is pending until the caller supplies an exit.
The next observation returns the exact DWORD once. Later observations
report that it was already observed. The existing process status and
captured stdout remain readable, and the session stays exited. The
pending state is a distinct variant, so every supplied DWORD,
including 259, is representable as a terminal result. This hosted
delivery rule has no OS wait handle, timeout, or guest API dispatch.
[WaitForSingleObject](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject) ·
[GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess)

Use the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress)
with the [exit readiness developer program](../packages/doors/core/fixtures/hosted_exit_readiness.rs)
as the source. It interleaves writes on two separately granted stdout
buffers and observes each modeled exit independently.

~~~text
before exit: both pending
after first exit: 0x80000103, first observed, second pending
after second exit: 0xdeadbeef, second observed
first stdout: first complete
second stdout: second complete
~~~

Authenticated terminal delivery and retirement remain responsibilities
of the installed owners. Observing this modeled exit produces neither
a native teardown receipt nor authority to publish a guest result.

## Hosted capture retirement

After a caller supplies a modeled exit, `StartupSession::retire_capture`
can take the session's stdout capture once. It detaches the original
stdout grant and returns a read-only view of exactly the written prefix
with the full retained DWORD. A session without a grant returns an
empty capture. Before exit, retirement returns `PendingExit` and
leaves the capture writable. Subsequent attempts return
`AlreadyRetired`. The session output view is empty after retirement.
The modeled status stays readable and writes remain refused.

The local capture is independent of wait observation. A caller can
retire before or after observing the exit. External backing status is
always `Unverified`. The [installed result collector](../packages/doors/result/src/lib.rs)
still needs ingress closure and same-launch projection retirement
evidence. The hosted capture does not authorize publication and does
not close an operating-system handle.
[CloseHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle) ·
[GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess)

Use the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress)
with the [capture retirement developer program](../packages/doors/core/fixtures/hosted_capture_retirement.rs)
as the source. It retires two independent stdout captures in different
orders relative to wait observation.

~~~text
first capture: left complete
second capture: right complete
modeled exits: 0x80000103, 0xdeadbeef
repeat retirement: already retired; external backing: unverified
~~~

### Hosted startup with bounded stdout progress

A validated [StartupSession](../packages/doors/core/src/startup_session.rs)
can also write the longest prefix that fits its granted capture through
`write_stdout_prefix`. The count reports the bytes accepted by that session.
The caller retains any unwritten suffix. A full capture accepts zero bytes,
and `write_stdout` still accepts all bytes or returns an error.

Run the [startup prefix developer program](../packages/doors/core/fixtures/hosted_startup_prefix.rs)
with the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress).
One caller renews its own write credit and retries the suffix while a peer
fills its separate capture. Each session retains its own modeled DWORD exit
and can return its borrowed capture once. External backing remains unverified.

~~~text
first accepted: 2, 0, 4; capture bytes: 6; exit: 0x80000103
peer accepted: 3, 0; capture bytes: 3; exit: 0xdeadbeef
~~~

### Separate stdout and stderr at startup

`StartupSession::start_with_stderr` lends a second caller-owned output
buffer to the same validated startup session. Each write reports the prefix
accepted by its own stream. The caller keeps the unwritten suffix, and a
full stderr capture leaves stdout capacity available. The ordinary
`StartupSession::start` retains its stdout-only behavior.

Retirement returns the two borrowed prefixes together with that session's
modeled DWORD exit. `RetiredCapture::stderr` returns `None` for a
stdout-only session and `Some` with an empty slice for an empty separate
grant. Exit observation remains independent of capture retirement. The
guest numeric stderr selector is still unsupported, and external backing
remains unverified.

Build the [startup streams developer program](../packages/doors/core/fixtures/hosted_startup_streams.rs)
with the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress).
The program checks each capture and its guard bytes after segmented writes
and retries. It retires one session while the peer can still write, then
starts a replacement in the first caller buffers and sees an empty capture.

~~~text
first: stdout 5 bytes, stderr 2 + 2 bytes; exit 0x80000103
peer: stdout 1 + 2 bytes, stderr 2 bytes; exit 0xdeadbeef
stdout-only stderr absent; explicit empty stderr retained
replacement capture: empty; exit 0x00000025
~~~

### Retain a hosted terminal summary

After reading the returned streams, consume the capture with
`RetiredCapture::into_summary`. Its `TerminalSummary` keeps the accepted
byte counts and exact modeled DWORD exit without borrowing either stream.
An absent stderr grant has no count. An empty granted stream has count zero.
Once the session and other borrows have ended, callers can reuse both output
buffers while keeping the summary. External backing remains unverified.

Build the [terminal summary developer program](../packages/doors/core/fixtures/hosted_terminal_summary.rs)
with the pinned recipe in [Hosted stdout progress](#hosted-stdout-progress).
It retries a refused startup with the same output buffers, finishes the peer
while the first caller's exit is pending, and checks that reuse leaves both
summaries intact.

~~~text
invalid environment refused; both buffers reused on retry
peer retired first: stdout 2, stderr 1, exit 0x00000103
caller retired: stdout 5, stderr 3, exit 0xffffffff
~~~

### Follow two hosted jobs through exit and drain

Build the same terminal summary developer program as above, naming the
output `hosted_terminal_summary` or `hosted_terminal_summary.exe`. Then run
one of these commands from the directory containing that executable.

~~~powershell
.\hosted_terminal_summary.exe --follow-two-jobs
~~~

~~~sh
./hosted_terminal_summary --follow-two-jobs
~~~

Each stdout line is an ordered record of space-separated `key=value`
fields. The job exit values are modeled DWORDs. The command exits `0`
with empty stderr. The `stderr` field contains bytes from that job's
separate synthetic diagnostic capture.

~~~text
job=first event=exit-observed exit=0x80000103 stdout_unread=3 stderr_unread=2
job=first event=partial-read stdout_unread=2 stderr_unread=1
job=peer event=progress exit=pending stdout_written=1 stderr_written=1
job=first event=drained stdout=abc stderr=!? stdout_eof=true stderr_eof=true exit=0x80000103
job=peer event=exit-observed exit=0x00000013 stdout_unread=3 stderr_unread=1
job=peer event=drained stdout=xyz stderr=~ stdout_eof=true stderr_eof=true exit=0x00000013
~~~

The fixture uses caller-owned captures. Repeating capture retirement on the
first session is refused. A nonempty read reports EOF after that stream's
bytes are exhausted. The no-argument form emits the terminal summary
transcript above.

#### Follow partial UTF-8 reads

Add `--split-utf8` after `--follow-two-jobs` to use the same lifecycle
with multibyte text in both jobs' stdout and stderr. Each stream starts
with a one-byte read. The readout reports the remaining byte counts and
prints text only after the full sequence is reassembled. EOF reflects the
end of each capture's bytes.

~~~text
job=first event=exit-observed exit=0x80000103 stdout_unread=3 stderr_unread=2
job=first event=partial-read stdout_unread=2 stderr_unread=1
job=peer event=progress exit=pending stdout_written=1 stderr_written=2
job=first event=drained stdout=猫 stderr=é stdout_eof=true stderr_eof=true exit=0x80000103
job=peer event=exit-observed exit=0x00000013 stdout_unread=3 stderr_unread=2
job=peer event=partial-read stdout_unread=2 stderr_unread=1
job=peer event=drained stdout=€ stderr=λ stdout_eof=true stderr_eof=true exit=0x00000013
~~~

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
