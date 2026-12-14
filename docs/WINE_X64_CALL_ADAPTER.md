# MRML Doors Windows x64 console call adapter

The portable [Doors x64 adapter](../packages/doors/core/src/x64/mod.rs) connects the three admitted `ConsoleImport`
operations to one guest-local `ConsoleFixture`. An accepted nonempty write
or termination produces a value-only `GuestResultEvent` for the
result collector. The adapter operates on the captured callee frame and
disposable byte views. Guest addresses select checked offsets only.

## ABI and fixture behavior

The fixture uses RCX, RDX, R8 and R9 for the first four integer or pointer
arguments. At callee entry, RSP is 8 modulo 16. The return slot and the four
home slots occupy 40 bytes, so WriteFile reads its fifth 64-bit argument
at RSP + 40. DWORD and UINT inputs use the low 32 bits. Integer and HANDLE
returns use RAX. ExitProcess produces a terminal outcome with a full
unsigned 32-bit value. The adapter does not execute a guest return or read
a return address as a target. [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)

| Import | Accepted behavior | Refusal within the fixture profile |
| --- | --- | --- |
| GetStdHandle | STD_OUTPUT_HANDLE returns an opaque 64-bit token issued by the current fixture. | Unsupported selectors return INVALID_HANDLE_VALUE. An absent stdout grant returns NULL. |
| WriteFile | The current stdout handle, a checked input span, a writable DWORD output slot and a null OVERLAPPED pointer describe a synchronous write. TRUE is returned in RAX and the exact count is stored little-endian. A zero-length write stores zero and consumes no console record. | Invalid handle or data span, an absent or overlapping count slot, a non-null OVERLAPPED argument or an exceeded output grant returns FALSE. The prior count and console prefix remain intact and no event is produced. |
| ExitProcess | The low 32 bits of RCX become the guest result, with no return to the application. | A call after termination produces no further result. |

Malformed callee stack frames have a structured refusal with no return
register value. The writable stack window must cover every inspected
stack slot. The input may be wholly inside that window or inside a
separate read-only image window. The count slot cannot overlap the input
or the active return, home or fifth-argument slots. Zero bytes require no
input dereference. File handles and asynchronous I/O remain outside this
profile. These operations preserve the fixture's last-error value. The
fixture preserves the count on refusal. The native WriteFile documentation
describes setting
a supplied count to zero before processing. [GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle),
[WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile),
[ExitProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-exitprocess)

Wine 11.0 is a behavioral reference at the previously pinned
`db11d0fe6a169c457e23d007e20404643d067aa8`. All adapter logic and synthetic
test frames are first-party Rust. [First checkpoint source provenance](WINE_CONSOLE_CHECKPOINT.md#public-interface-references)

## Hosted qualification

Use Oracle 6 r2 at `725c06fe9f32c87125361fadd06faa19be82ee0a` and run
`mrml test org.mrml.library.windows-compat --target windows --release`.
Use `--target linux` for non-root Debian 13 WSL ext4 and
`mrml build org.mrml.library.windows-compat --target native --release`
for the freestanding compile.

`ConsoleGuestBytes` holds disposable slices. Its private span checks are
limited to one writable fixture window and one optional disjoint read-only
input window. [Gigakernel guest mappings](../packages/system/kernel/src/vm.rs)
and backend memory ownership stay with their existing owners.

The separate offline integration replay requires the Doors PE package
for `ConsolePePlan::bindings` and the shared `PeFileInspection` view for
the original payload at RVA `0x2000`. It uses the Doors result collector
for ordered records and `validate_after_teardown`. The result package
re-exports the common `GuestResultEvent` from the Doors core in that
integration. The adapter and its focused tests build with the core alone.
The replay uses the exact first-party PE as data, checks the original
25 console bytes and count at RSP + `0x3c`, and validates exit
`0x00000025` and the full-width control `0x01020325`.

## Synthetic WriteConsoleW

The explicit screen-buffer fixture models a synchronous `WriteConsoleW`
call using the same instance-scoped stdout grant. It takes little-endian
UTF-16, counts code units in the low 32 bits of R8, requires a null fifth
argument and a checked writable DWORD count slot, and returns TRUE in RAX
on success. It appends UTF-8 to the bounded collector and reports the
original UTF-16 count, including both units of each surrogate pair. An
invalid surrogate, invalid or overlapping buffer, foreign handle, or
insufficient UTF-8 budget refuses the entire write and preserves the
count slot. A zero-length write produces no stdout event.

The scope covers value-only text in a synthetic screen buffer. Redirected
output, `WriteConsoleA`, cursor behavior and native rendering remain outside
this profile. Modeled writes preserve the fixture's last-error value. The
original PE profile admits three imports. The explicit fixture entry is exercised by
`--console-text` in the [data-only replay](WINE_X64_OFFLINE_REPLAY.md).
[Microsoft WriteConsole](https://learn.microsoft.com/en-us/windows/console/writeconsole) ·
[Microsoft UTF-16 surrogate guidance](https://learn.microsoft.com/en-us/windows/win32/intl/surrogates-and-supplementary-characters)

## Synthetic GetConsoleMode

The explicit readable screen-buffer fixture answers a mode query for its
issued stdout handle. The caller still supplies the stdout grant. RCX holds
that handle, RDX points to one writable guest DWORD, and a successful
query returns TRUE in RAX. The fixture reports `ENABLE_PROCESSED_OUTPUT`
(`0x0001`) and `ENABLE_WRAP_AT_EOL_OUTPUT` (`0x0002`), encoded as the
little-endian value `0x00000003`. The query uses two arguments, writes
no count, and emits no console event. It leaves the destination untouched
on refusal. Plain streams, write-only screen fixtures, and unissued or
foreign handles cannot query the mode.

These are fixed mode flags for the hosted fixture. Cursor behavior, stdin,
and mode-setting are outside the model. A test-only IAT replay selects
the query, and the default PE resolver continues to refuse the import.
[Microsoft GetConsoleMode](https://learn.microsoft.com/en-us/windows/console/getconsolemode)

## Synthetic GetConsoleOutputCP

Win32's `GetConsoleOutputCP(void)` returns the output code page of the
calling process's console as a `UINT`, with zero indicating failure.
Windows uses that page for console character conversion. The system ANSI
code page comes from `GetACP`, and the Unicode `WriteConsoleW` path takes
UTF-16 directly.

The offline fixture can supply read-only output-code-page metadata at
session startup. The explicit UTF-8 profile reports `CP_UTF8` (65001) in EAX.
The query reads no argument registers, writes no guest memory, and emits
no result event. A session without this grant returns zero. Stdout and
screen-buffer mode use independent grants. The fixture has no host locale
lookup or code-page setter. The query preserves the fixture's last-error
value. Its `WriteConsoleW` transport encodes UTF-16 to UTF-8 independently
of this query.
The default PE resolver refuses the import.

[Microsoft GetConsoleOutputCP](https://learn.microsoft.com/en-us/windows/console/getconsoleoutputcp) ·
[Microsoft GetACP](https://learn.microsoft.com/en-us/windows/win32/api/winnls/nf-winnls-getacp) ·
[Microsoft console code pages](https://learn.microsoft.com/en-us/windows/console/console-code-pages)

## Synthetic GetCommandLineW

Windows exposes the calling process's command-line string through
`GetCommandLineW(void)`. The system manages the lifetime, and applications
must leave the string intact. The Doors fixture retains the original,
NUL-terminated UTF-16 units alongside its parsed startup arguments.

The fixture caller supplies a read-only guest range containing those exact
little-endian units. The adapter binds it once, checks the full range and
two-byte alignment, and returns the same guest address in RAX while that
binding remains in the current checked memory view. Calls read no argument
registers, write no memory, and emit no result event. Missing or different
backing stops the synthetic call. No Windows process parameters or
executable-path normalization are modeled. The default PE resolver refuses
the import.

[Microsoft GetCommandLineW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getcommandlinew)

## Synthetic GetCommandLineA

Windows' `GetCommandLineA(void)` converts the original Unicode command
line using the calling process's ANSI code page. Supported Windows
versions can select UTF-8 as the process code page with `activeCodePage`.
The console output code page applies to console output.

This fixture accepts only an explicit `ProcessAnsiCodePage::Utf8`
(65001). It encodes the original validated UTF-16 sequence, including
the terminating NUL, without changing quotes, separators, or parsed
arguments. The 256-unit input ceiling bounds the encoded view to 766
bytes. Other page identifiers are unsupported. Invalid UTF-16 is
refused at startup. The fixture has no legacy conversion, substitution,
manifest parsing, or host locale lookup.

The fixture caller supplies a separate, read-only byte range containing
that exact encoding. The adapter binds it once, refuses overlap with
the wide view, and returns its guest address in RAX only while the
current memory view retains the same backing. Truncated, mismatched,
or substituted backing stops the synthetic call without a write or a
result event. The default PE resolver refuses the import.

[Microsoft GetCommandLineA](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getcommandlinea) ·
[Windows UTF-8 process code page](https://learn.microsoft.com/en-us/windows/apps/design/globalizing/use-utf8-code-page) ·
[Microsoft GetConsoleOutputCP](https://learn.microsoft.com/en-us/windows/console/getconsoleoutputcp)

## Synthetic GetExitCodeProcess

Windows requires a process handle with `PROCESS_QUERY_INFORMATION` or
`PROCESS_QUERY_LIMITED_INFORMATION`. A successful call returns a nonzero
`BOOL` and writes a `DWORD` through `lpExitCode`. A running process yields
`STILL_ACTIVE` (259). A process that actually exits with 259 yields the
same number, so the value alone cannot establish termination.

The fixture harness explicitly issues a separate query token for its own
instance. A stdout token, another instance's token, and the Win32
pseudohandle value cannot authorize this query. The checked x64 call takes
the query token in RCX and a four-byte destination in RDX. It verifies
the writable range and active frame before writing the full little-endian
value. An invalid handle or ordinary destination refusal returns zero and
leaves memory untouched.

The fixture retains running state separately from every recorded exit
code. The harness can query a retained instance after it has recorded
termination. The observer only reads that synthetic state. The query
emits no terminal event, consumes no stdout budget, and supplies no
retirement evidence. The default PE resolver refuses the import.

[Microsoft GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess) ·
[Windows process access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)

## Synthetic process identity

Win32's `GetCurrentProcessId()` returns the calling process identifier as a
`DWORD`. `GetProcessId(HANDLE)` returns a process identifier on success or zero
on failure and requires process-query access on the handle.

The offline fixture accepts a caller-supplied nonzero `u32` at construction.
`GetCurrentProcessId` ignores all argument registers and reads the configured
value while the fixture is running. A fixture without configured identity
has no modeled return for that call. `GetProcessId` requires the separately
issued current-instance query token in RCX. It returns zero for absent identity
metadata or an invalid token. The retained fixture observer can use the same
token after the fixture exits, as with the exit-status query.

Both calls return the identifier in EAX, write no guest memory, and emit no
result event. The fixture token allocator stays above the full `DWORD` range.
Numeric fixture identifiers may repeat in independent fixtures and carry no
query rights. Scope follows the issued token. Both calls preserve the
fixture's last-error value and use synthetic identity metadata. The test
resolver can select both imports. The default PE resolver refuses both.

[Microsoft GetCurrentProcessId](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocessid) ·
[Microsoft GetProcessId](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessid)

## Synthetic current-thread identity

Win32's `GetCurrentThreadId()` returns the calling thread's identifier as a
`DWORD`. The one-thread offline fixture accepts a caller-supplied nonzero
thread ID alongside its process ID. The value belongs to that fixture's
launch and needs no stdout or process-query token.

The modeled call ignores argument registers, checks the callee stack, and
returns the configured value in EAX while the fixture is running. The
fixture refuses calls with an absent ID, an invalid stack, or after exit
without a modeled return value. The call performs no guest writes and
emits no result event. The thread ID carries no authority and there is no
host thread lookup. The test-only PE resolver selects the import. The
default resolver refuses it.

[Microsoft GetCurrentThreadId](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentthreadid)

## Synthetic last-error value

Win32's `GetLastError()` reads the calling thread's `DWORD` last-error
value. `SetLastError(DWORD)` stores a value for that thread and returns
`VOID`.

The offline adapter initializes the synthetic thread's value to zero
when constructing the fixture. `GetLastError` ignores argument registers
and returns the stored value in EAX. `SetLastError` takes the low 32 bits
of RCX and returns without a modeled RAX value. Both calls require a
running fixture and a checked callee stack. Neither call writes guest
memory, emits a result event, or uses host thread-local storage.

Only an accepted setter changes the slot. Unrelated modeled operations
preserve it, including refusals without a defined Win32 error mapping.
The test-only PE resolver selects both imports. The default resolver
refuses them.

[Microsoft GetLastError](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-getlasterror) ·
[Microsoft SetLastError](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-setlasterror)

## Synthetic main-image module handle

Win32's `GetModuleHandleW(NULL)` returns the module handle for the
executable that created the calling process. On x64 that handle carries
the full image base.

The data-only fixture admits this query through the checked PE plan. The
caller supplies the proposed image and initial stack, and the plan checks
the image extent, entry and disjoint stack. The read-only byte view must
hold the exact borrowed file-backed headers at the proposed image base.
The query borrows one synthetic ABI fixture and checks the running
fixture, active callee frame, stack window and the same header slice on
each call. The successful result is the synthetic guest image base in
RAX.

An absent or mismatched header window cannot establish the binding. A
former view, copied headers or a non-NULL name cannot produce an image
handle. Non-NULL RCX returns a modeled NULL without reading the name or
looking up modules. The query preserves modeled last-error state. It
does not create a mapping or authorize use of the returned address beyond
this fixture. The default PE resolver refuses the import.

[Microsoft GetModuleHandleW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandlew) ·
[Microsoft Windows data types](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types)

## Synthetic main-image file name

Win32's `GetModuleFileNameW` uses a `DWORD` capacity in `WCHAR` units.
On full-fit success, it includes a UTF-16 NUL in the buffer and returns
the code-unit count excluding that terminator.

The offline fixture accepts an explicit nonempty startup name of up to
260 UTF-16 code units including NUL. It rejects an embedded NUL, a missing
terminator or ill-formed UTF-16. It preserves the supplied name as data
and does no path lookup or normalization.

RCX selects the same admitted main image through NULL or the exact
synthetic handle. RDX selects a checked writable destination, and the
low 32 bits of R8 give capacity. The call checks the running fixture,
callee frame and exact admitted image view before copying. It checks and
writes only the prefix needed for the complete name and NUL. The prefix
cannot overlap the active return or home slots. Extra buffer bytes stay
intact, and a surrogate pair counts as two units.

The fixture implements only full-fit output. Native truncation and its
last-error behavior are outside this profile. Refusals on checked frames
return modeled zero before writing. The fixture preserves last-error
state and emits no result event. The default PE resolver refuses the
import.

[Microsoft GetModuleFileNameW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulefilenamew)

## Synthetic startup information

Microsoft defines `GetStartupInfoW` as a void call with one output pointer.
The fixture accepts it only when the caller supplies the explicit
all-unset startup profile. RCX selects an eight-byte-aligned destination
for the complete 104-byte x64 `STARTUPINFOW` record.

| Offsets | x64 fields | Fixture value |
| --- | --- | --- |
| 0–3 | `cb` | Little-endian DWORD 104 |
| 4–7 | Alignment padding | Zero |
| 8–31 | `lpReserved`, `lpDesktop`, `lpTitle` | NULL pointers |
| 32–63 | `dwX` through `dwFlags` | Zero DWORDs |
| 64–67 | `wShowWindow`, `cbReserved2` | Zero WORDs |
| 68–71 | Alignment padding | Zero |
| 72–79 | `lpReserved2` | NULL pointer |
| 80–103 | `hStdInput`, `hStdOutput`, `hStdError` | NULL handles |

The fixture validates the running instance, the callee frame, and the
full destination before copying. The range must fit the writable window
and be disjoint from the active return and home slots. Refusals write
nothing and provide no modeled return register. A successful call leaves
last-error state intact and emits no result event. A console grant has no
effect on this record. Other startup profiles remain unsupported and the
default PE resolver refuses the import.

[Microsoft GetStartupInfoW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getstartupinfow) ·
[Microsoft STARTUPINFOW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-startupinfow) ·
[Microsoft x64 type and aggregate layout](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions?view=msvc-170#x64-aggregate-and-union-layout)

## Initial fixture stack

The first-party no-CRT entry uses the Windows x64 calling convention.
On a disposable writable window, the inspector rounds the upper bound
down to a 16-byte caller boundary and checks a 40-byte prefix ending there.
Its start is the proposed entry RSP. It covers the return slot followed by
four home slots and shares the same bounds and alignment check as import
dispatch. The result describes only those slots. A future guest owner must
provide adequate stack capacity for the entry body and its nested calls,
establish the return-slot policy, and transfer control separately.
[Microsoft x64 stack usage](https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170)

## Runtime prerequisites

The shared guest needs first-party ABI landing stubs, application-only
mapping with final RX and R protections, and private staging for the
guest-address views. The broker needs authenticated ingress for the
exact console and exit projection. Before live publication, the generic
[application lifecycle](../packages/system/kernel/src/application_microvm.rs)
and [projection owner](../packages/system/kernel/src/microvm_projection.rs)
must attest teardown and retirement for the same launch.

The existing [KVM](../packages/tools/vmm/kvm-run/src/main.rs) and
[WHP](../packages/tools/vmm/whp-run/src/main.rs) projection owners check
the endpoint and finish capability, RAM and vCPU retirement after guest
destruction. They return `Result<()>` today. The lifecycle owner that
completes those operations is the place to issue the matching typed
projection-retirement receipt. The native Gigakernel path still needs its
Doors application factory and ingress wired to the same lifecycle.
Guest execution remains unverified on Gigakernel, KVM, and WHPX.
