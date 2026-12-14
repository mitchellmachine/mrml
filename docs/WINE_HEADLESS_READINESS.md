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

Keep the published no-CRT PE as the first launch target. Its required
imports already fit the checked profile, and the offline replay specifies
the original 25-byte output and full unsigned exit status. The next
dependency is an application-only owner at `ApplicationMicrovmFactory`
that can bind the measured image, its checked entry and stack, and the
bounded console/exit capability to the exact `ApplicationMicrovmEndpoint`.
Before publishing output, the backend owners also need authenticated
ingress and observed retirement of that same guest and projection.
The [Doors lifecycle inventory](../packages/doors/LIFECYCLE.md) tracks
the separate Gigakernel, KVM and WHPX ownership prerequisites.

For the standard-Rust comparison, the highest-leverage offline startup
slice is a read-only inventory for the exact declared TLS storage, index
and callback ranges and their section permissions. That boundary is
independent of whether any import name has a fixture implementation.
The current negative test holds the three default imports constant and
proves that adding the TLS directory alone returns `ImportShape`.
Subsequent standard-Rust work also needs CRT startup/exit and the wider
import contract. `GetStartupInfoW` appears in neither sample.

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
