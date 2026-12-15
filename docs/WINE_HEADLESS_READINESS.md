# MRML Doors headless console readiness

This matrix compares two first-party x64 PE32+ console images on signed MRML
base `fe0a4aa5a3a104491e166b80fe0441e92cd56cbd`. The inspection reads both
images as data. The standard-Rust comparison has no execution receipt.
The import tables describe linker output, with call reachability unverified.

## Exact images

| Property | Published no-CRT reference | Standard-Rust comparison |
| --- | --- | --- |
| Source | [console.rs](../packages/doors/core/fixtures/console.rs) | [std_console.rs](../packages/doors/pe/fixtures/std_console.rs) |
| SHA-256 | `ae0d30da4fbcaea943bf4e10e0e52ff2a44ba97228f55ffe4458857f1b0a1856` | `65d7e750f7b6f3fd84fb9113b2c3a5316ad08f930e6572b9cf5a9fe04da2c5af` |
| File and declared image sizes | 7,680 bytes, `0xb000` | 525,824 bytes, `0x6e000` |
| Preferred base and entry RVA | `0x140000000`, `0x1000` (`fixture_entry`) | `0x140000000`, `0x13b0` (`mainCRTStartup`) |
| Stack reserve and initial commit in the PE | 1 MiB and 4 KiB | 1 MiB and 4 KiB |
| Named imports | 3 across 1 DLL, zero ordinals | 101 across 13 DLLs, zero ordinals |
| TLS directory | Absent | RVA `0x40440`, size `0x28`, TLS template and callback-array address present |
| Import directory and IAT sizes | `0x28`, `0x20` | `0x118`, `0x390` |
| Existing Doors default profile | Accepts an offline plan. Ordinary `PeImage` kernel and service paths refuse imports. | Returns `ImportShape` before name selection. Both the TLS-directory rule and the one-descriptor/three-slot rule exclude this image. |

The existing [x64 replay](WINE_X64_OFFLINE_REPLAY.md) checks a 128-byte
disposable stack window for the no-CRT image. At `0x70000058` its
40-byte initial prefix covers the return slot and four home slots. Its
entry page is RX by declared intent, and its file-backed IAT is
`[0x21d0, 0x21f0)` with R intent. The PE stack header describes the
Windows image's reserve and commit request. The replay checks only the
synthetic prefix. It provides no evidence of the standard-Rust entry's stack
depth or of CRT and TLS initialization.
[Microsoft PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) ·
[Microsoft x64 stack usage](https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170)

## Import coverage

The no-CRT reference imports `kernel32.dll!ExitProcess`,
`kernel32.dll!GetStdHandle`, and `kernel32.dll!WriteFile`. These three
form its exact default offline profile. The standard-Rust comparison shares
only `KERNEL32.dll!GetStdHandle`. Its file-output and exit imports include
`ntdll.dll!NtWriteFile` and the CRT `exit` and `_exit` entry points.
Those names have no existing Doors model.

The standard-Rust table has one default-profile name, five modeled only by
explicit synthetic fixtures, and 95 unsupported names. A modeled name
describes the documented fixture subset and carries no image admission.

| Standard-Rust DLL | Scope | Exact names |
| --- | --- | --- |
| `KERNEL32.dll` | Default-profile name | `GetStdHandle` |
| `KERNEL32.dll` | Synthetic only | `GetCurrentThreadId`, `GetLastError`, `GetModuleHandleW`, `SetLastError`, `WriteConsoleW` |

The other 45 `KERNEL32.dll` names are unsupported.

- `AddVectoredExceptionHandler`, `CloseHandle`, `CreateFileMappingA`,
  `CreateFileW`, `CreateToolhelp32Snapshot`, `DeleteCriticalSection`,
  `DuplicateHandle`, `EnterCriticalSection`, `FlsAlloc`, `FlsFree`,
  `FlsSetValue`, `FormatMessageW`, `GetCurrentDirectoryW`,
  `GetCurrentProcess`, `GetCurrentThread`, `GetEnvironmentVariableW`,
  `GetFileInformationByHandle`, `GetFileInformationByHandleEx`,
  `GetFullPathNameW`, `GetModuleHandleA`, `GetModuleHandleExW`,
  `GetProcAddress`, `GetProcessHeap`, `HeapAlloc`, `HeapFree`, `HeapReAlloc`,
  `InitializeCriticalSection`, `IsThreadAFiber`, `LeaveCriticalSection`,
  `MapViewOfFile`, `Module32FirstW`, `Module32NextW`, `MultiByteToWideChar`,
  `RtlCaptureContext`, `RtlLookupFunctionEntry`, `RtlRestoreContext`,
  `RtlUnwindEx`, `RtlVirtualUnwind`, `SetThreadStackGuarantee`,
  `SetUnhandledExceptionFilter`, `Sleep`, `UnmapViewOfFile`, `VirtualProtect`,
  `VirtualQuery`, `WaitForSingleObject`.

Every name in these twelve descriptors is unsupported.

| DLL | Exact named imports |
| --- | --- |
| `ntdll.dll` | `NtQueryVolumeInformationFile`, `NtWriteFile`, `RtlNtStatusToDosError` |
| `api-ms-win-core-synch-l1-2-0.dll` | `WaitOnAddress`, `WakeByAddressAll`, `WakeByAddressSingle` |
| `api-ms-win-crt-stdio-l1-1-0.dll` | `__acrt_iob_func`, `__p__commode`, `__p__fmode`, `__stdio_common_vfprintf`, `fflush`, `fputc`, `setvbuf` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `__p___argc`, `__p___argv`, `_cexit`, `_configure_narrow_argv`, `_crt_atexit`, `_errno`, `_exit`, `_fpreset`, `_initialize_narrow_environment`, `_initterm`, `_initterm_e`, `_seh_filter_exe`, `_set_app_type`, `_set_invalid_parameter_handler`, `abort`, `exit`, `strerror` |
| `api-ms-win-crt-locale-l1-1-0.dll` | `_configthreadlocale`, `localeconv` |
| `api-ms-win-crt-heap-l1-1-0.dll` | `_set_new_mode`, `free`, `malloc` |
| `api-ms-win-crt-private-l1-1-0.dll` | `memcmp`, `memcpy`, `memmove` |
| `api-ms-win-crt-string-l1-1-0.dll` | `memset`, `strlen`, `strnlen`, `wcslen`, `wcsnlen` |
| `api-ms-win-crt-math-l1-1-0.dll` | `__setusermatherr` |
| `api-ms-win-crt-environment-l1-1-0.dll` | `__p__environ`, `getenv` |
| `api-ms-win-crt-filesystem-l1-1-0.dll` | `_lock_file`, `_unlock_file` |
| `api-ms-win-crt-convert-l1-1-0.dll` | `mbrtowc`, `wcrtomb` |

## Next headless slice

Keep the published no-CRT PE as the first launch target.

| Phase | What the current source and evidence establish |
| --- | --- |
| Declared image imports | `ConsolePePlan::from_bytes` inspects the exact image as data and pairs each of its three named imports with its checked IAT slot RVA. The plan describes the imports and layout. [PE inspection](WINE_PE_INSPECTION.md) |
| Modeled console calls | The hosted replay takes typed operations from that plan and supplies Rust-owned x64 call frames. A separate stdout grant supplies the synthetic handle. `WriteFile` checks the caller's counted bytes and reports a DWORD count, and `ExitProcess` carries a `u32`. [Hosted replay](WINE_X64_OFFLINE_REPLAY.md) |
| Tested hosted handoff | The original payload yields 25 stdout bytes and exit 37. A separate synthetic control carries `0x01020325`. The collector checks the exact modeled live endpoint, event sequence and byte budget, then validates the staged result after ingress closure and synthetic guest retirement. [Result boundary](WINE_APPLICATION_RESULT.md) |
| Installed guest | The ordinary PE loader refuses imports. An installed image loan, application projection, authenticated console and terminal delivery, and observed same-launch projection and backing retirement remain unverified for this sample. [Doors lifecycle](../packages/doors/LIFECYCLE.md) |

The hosted replay's `--iat-slots` mode selects the typed operations from
the original PE's checked IAT slots before using the existing synthetic
frames. It checks the same exact 25-byte stdout, DWORD write count and
exit 37. The default replay keeps semantic ordering. A separate
`--iat-slot-refusal` control refuses an unbound slot and a slot whose
operation differs from the requested role while preserving caller output.
[Replay commands](WINE_X64_OFFLINE_REPLAY.md#original-iat-slot-replay)

The installed bring-up still requires the following owner transitions in
order.

1. The installed application owner must retain the selected Storage file
   identity and version, then lend the exact verified immutable payload
   for the current application generation to `ConsolePePlan::from_bytes`.
   [Installed byte handoff](../packages/doors/LIFECYCLE.md#installed-application-byte-handoff)
2. The backend owner at `ApplicationMicrovmFactory::prepare` must bind
   that measured image, checked entry and stack, and the granted console
   endpoint to the same retained launch before activation.
   [Backend owner handoffs](../packages/doors/LIFECYCLE.md#backend-owner-handoffs)
3. The ingress owner must authenticate and record bounded stdout and the
   full terminal value against that live launch before closing ingress.
4. The result owner must confirm that the guest, projection and private
   backing retired on that same launch before publishing the result.
   [Launcher owner sequence](platform/LAUNCHER_APPLICATION_RESULT_OWNER.md#required-owner-sequence)

The [static TLS inventory](#static-tls-inventory) describes the exact
standard-Rust sample's initialized storage, index slot, and callback-list
address presence. It checks those declarations against the PE's section
extents and declared access. The default-profile regression holds the
three imports constant and proves that adding the TLS directory alone
returns `ImportShape`.
Subsequent standard-Rust work also needs CRT startup/exit and the wider
import contract. `GetStartupInfoW` appears in neither sample.

## Static TLS inventory

The [hosted fixture](../packages/doors/pe/fixtures/inspect_std_tls.rs)
opens the documented comparison sample at its fixed output path, checks
the exact length and SHA-256, and uses the checked PE inspection view.
It uses the preferred image base recorded for that exact digest to
convert the TLS directory's VAs to image-relative coordinates.

| Declaration | Checked extent or value | Section |
| --- | --- | --- |
| PE32+ TLS directory | RVA `[0x40440, 0x40468)`, 40 file-backed bytes | 2, `.rdata`, R |
| Initialized template | RVA `[0x49000, 0x49060)`, file `[0x44c00, 0x44c60)`, 96 bytes | 6, `.tls`, RW |
| Declared TLS zero-fill and total | 0 zero-fill bytes, 96 bytes total, 8-byte alignment | TLS directory values |
| Index slot | RVA `[0x459f0, 0x459f4)`, complete writable DWORD extent | 4, `.data`, RW |
| Callback-list address | Present, with one aligned address-sized extent in file-backed read-only data | 2, `.rdata`, R |

The report uses file and RVA extents only. Section flags express declared
access. TLS zero-fill belongs to the TLS template and is counted
separately from PE section padding. The callback-list check stops at its
declared address and section membership. It examines no list entries.
There is no import resolution, image admission, TLS allocation, index
assignment, or callback execution in this path. The default Doors
inspection still refuses the same image with `ImportShape`.
[Microsoft PE/COFF TLS directory](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-tls-directory)

### Startup declarations and support

Run the same reporter with `--startup` to compare the digest-pinned image's
checked declarations with the actual default console admission decision.
The checked entry RVA is `0x13b0` in a file-backed executable, read-only
section. The import directory `[0x40490, 0x405a8)`, IAT
`[0x40938, 0x40cc8)`, and TLS directory `[0x40440, 0x40468)` all occupy
file-backed read-only extents. The reporter checks these extents through
the existing PE inspection view and observes `ImportShape` from the
default plan on the same bytes.

The PE records describe where startup metadata lives. A later runtime
would still need a thread TLS owner to initialize the template and index,
and a CRT contract for startup and exit, including the wider runtime
imports listed above. The report measures neither import calls nor a
working CRT or TLS implementation. Trusted Launcher still owns any
installed image handoff.

A separate hosted test verifies that the exact sample's x64 exception
directory occupies the complete file-backed read-only `.pdata` extent
`[0x47000, 0x483e0)`. It checks the directory range through the same PE
inspection view. It interprets no unwind records.

### Hosted TLS scratch lifecycle

Run the reporter with `--tls-template` to initialize caller-owned byte
scratch from the same digest-checked template used by the TLS inventory.
The checked section and file range bind the declaration to the immutable
input bytes. The initializer checks the full required capacity before
writing, copies only the initialized range, and zeros exactly the declared
tail. The local layout reports the initialized length, zero-fill length, and
declared alignment. The alignment is PE metadata. Scratch is an ordinary
byte slice with no address or placement contract.

One hosted test checks an unchanged short buffer and guards, then retries
with the exact 96-byte extent from the published sample. That sample has
zero declared tail bytes. Two sessions from the same sample verify
independent scratch ownership. Explicit release clears the full local
extent and ends the borrow so that the caller can reuse the buffer. The
peer's scratch and both buffers' surrounding bytes stay intact. A separate
synthetic byte-only test covers a three-byte zero-fill tail. This gives no
installed TLS slot, callback execution, or image handoff. Trusted Launcher
still owns the installed image handoff.

After the comparison build below, use pinned `mrml build` for
`org.mrml.library.windows-compat-pe --target PLATFORM --release`.
Substitute the corresponding `target/mrml-native/PLATFORM/release`
directory for `ARTIFACTS`, using `windows` or `linux` as appropriate.
Compile a hosted reporter with the following command and run the reporter
from the repository root. Use an `.exe` suffix on Windows.

~~~text
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_kernel=ARTIFACTS/libmrml_kernel.rlib --extern mrml_windows_compat_pe=ARTIFACTS/libmrml_windows_compat_pe.rlib --extern mrml_crypto=ARTIFACTS/libmrml_crypto__core.rlib packages/doors/pe/fixtures/inspect_std_tls.rs -o REPORTER
REPORTER
REPORTER --startup
REPORTER --tls-template
~~~

## Reproduce the data-only comparison

Use pinned Oracle 6 r2 at `725c06fe9f32c87125361fadd06faa19be82ee0a`
and its bundled LLVM-MinGW 23.1.6 at
`5b10d2d74929eae78912771222c9855af97496f4`. The standard-Rust build
reproduced the same hash on two builds at the same output path. Obtain
the exact no-CRT image from the
[reference build recipe](WINE_CONSOLE_CHECKPOINT.md#replay-and-evidence)
and verify the digest above. Run the comparison from the repository root
with `MRML_ORACLE6_ROOT` pointing at the installed pinned toolchain.

~~~powershell
$bin = Join-Path $env:MRML_ORACLE6_ROOT 'bin'
$mingw = Join-Path $env:MRML_ORACLE6_ROOT 'llvm-mingw/bin'
$env:Path = "$bin;$mingw;$env:Path"
$linker = Join-Path $mingw 'x86_64-w64-mingw32-clang.exe'
New-Item -ItemType Directory -Force target/doors/readiness | Out-Null
& "$bin/rustc.exe" --edition 2024 --target x86_64-pc-windows-gnullvm --crate-name doors_std_console -D warnings -C panic=abort -C opt-level=2 -C lto=thin -C codegen-units=1 -C "linker=$linker" -C link-arg=-Wl,--no-insert-timestamp packages/doors/pe/fixtures/std_console.rs -o target/doors/readiness/std-console.exe
$images = @('target/doors/reference/console.exe', 'target/doors/readiness/std-console.exe')
foreach ($image in $images) {
    if ((Get-Item -LiteralPath $image).Length -gt 1MB) { throw 'Fixture exceeds the inspection limit' }
    Get-FileHash -LiteralPath $image -Algorithm SHA256
    & "$mingw/llvm-readobj.exe" --file-headers --sections --coff-imports --coff-tls-directory $image
}
~~~

Use the [checked host inspector](WINE_PE_INSPECTION.md#hosted-qualification)
with each image as its file argument. Pinned Windows and non-root Debian
both accepted the no-CRT inspection, refused the standard-Rust image
with `ImportShape`, and passed 29 Doors PE unit tests with warnings denied.
